use std::io::{self, BufRead, BufReader, Cursor, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::thread;
use std::time::Duration;

use crate::http::{HttpError, Upstream, build_upstream_request, json_escape, read_request};
use crate::inject;
use crate::redact;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Warn,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub upstream: Upstream,
    pub mode: Mode,
    pub threshold: u8,
    pub redact_response: bool,
}

pub fn serve(listener: TcpListener, config: ProxyConfig) -> Result<(), String> {
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let cfg = config.clone();
                thread::spawn(move || {
                    if let Err(err) = handle_connection(stream, &cfg) {
                        eprintln!("proxy error: {err}");
                    }
                });
            }
            Err(err) => {
                eprintln!("accept error: {err}");
            }
        }
    }
    Ok(())
}

fn write_json_error(
    stream: &mut TcpStream,
    status: &str,
    message: &str,
    err_type: &str,
) -> Result<(), String> {
    let body = format!(
        "{{\"error\":{{\"message\":\"{}\",\"type\":\"{}\"}}}}",
        json_escape(message),
        json_escape(err_type)
    );
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(resp.as_bytes())
        .map_err(|e| format!("failed to send HTTP error response: {e}"))?;
    let _ = stream.flush();
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn is_redactable_content_type(ct: &str) -> bool {
    let lower = ct.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    lower.contains("text/")
        || lower.contains("application/json")
        || lower.contains("application/javascript")
        || lower.contains("application/xml")
        || lower.contains("+json")
        || lower.contains("+xml")
}

fn status_has_no_body(status_line: &str) -> bool {
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok());
    matches!(code, Some(100..=199 | 204 | 304))
}

fn build_response_headers(
    status_line: &str,
    headers: &[(String, String)],
    content_length: Option<usize>,
    keep_chunked: bool,
) -> Vec<u8> {
    let mut head = String::with_capacity(256 + headers.len() * 48);
    head.push_str(status_line);
    head.push_str("\r\n");

    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("connection") {
            continue;
        }
        if !keep_chunked && k.eq_ignore_ascii_case("transfer-encoding") {
            continue;
        }
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }

    if let Some(len) = content_length {
        head.push_str(&format!("Content-Length: {len}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    head.into_bytes()
}

fn write_http_chunk(client: &mut TcpStream, data: &[u8]) -> Result<(), String> {
    if data.is_empty() {
        return Ok(());
    }
    let chunk_header = format!("{:x}\r\n", data.len());
    client
        .write_all(chunk_header.as_bytes())
        .and_then(|()| client.write_all(data))
        .and_then(|()| client.write_all(b"\r\n"))
        .map_err(|e| format!("failed writing chunk: {e}"))?;
    let _ = client.flush();
    Ok(())
}

fn redact_bytes(data: &[u8], total_redactions: &mut usize) -> Vec<u8> {
    match std::str::from_utf8(data) {
        Ok(text) => {
            let red = redact::redact(text);
            *total_redactions += red.count;
            red.text.into_bytes()
        }
        Err(_) => data.to_vec(),
    }
}

fn forward_redacted_response(upstream: &mut TcpStream, client: &mut TcpStream) -> Result<usize, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            client
                .write_all(&buf)
                .map_err(|e| format!("failed forwarding upstream headers: {e}"))?;
            io::copy(upstream, client)
                .map_err(|e| format!("failed streaming upstream response: {e}"))?;
            let _ = client.flush();
            return Ok(0);
        }
        let n = upstream
            .read(&mut chunk)
            .map_err(|e| format!("failed reading upstream response headers: {e}"))?;
        if n == 0 {
            if !buf.is_empty() {
                client
                    .write_all(&buf)
                    .map_err(|e| format!("failed forwarding truncated upstream response: {e}"))?;
                let _ = client.flush();
            }
            return Ok(0);
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let Ok(head_str) = std::str::from_utf8(&buf[..header_end]) else {
        client
            .write_all(&buf)
            .map_err(|e| format!("failed forwarding non-UTF8 response headers: {e}"))?;
        io::copy(upstream, client)
            .map_err(|e| format!("failed streaming upstream response: {e}"))?;
        let _ = client.flush();
        return Ok(0);
    };

    let mut lines = head_str.split("\r\n");
    let Some(status_line) = lines.next() else {
        client
            .write_all(&buf)
            .map_err(|e| format!("failed forwarding upstream response: {e}"))?;
        io::copy(upstream, client)
            .map_err(|e| format!("failed streaming upstream response: {e}"))?;
        let _ = client.flush();
        return Ok(0);
    };

    let mut headers = Vec::new();
    let mut is_encoded = false;
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    let mut content_type = "";

    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            client
                .write_all(&buf)
                .map_err(|e| format!("failed forwarding malformed response headers: {e}"))?;
            io::copy(upstream, client)
                .map_err(|e| format!("failed streaming upstream response: {e}"))?;
            let _ = client.flush();
            return Ok(0);
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-encoding") {
            let lower = value.to_ascii_lowercase();
            if !lower.is_empty() && lower != "identity" {
                is_encoded = true;
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if value.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            content_length = value.parse::<usize>().ok();
        } else if name.eq_ignore_ascii_case("content-type") {
            content_type = value;
        }
        headers.push((name.to_string(), value.to_string()));
    }

    if is_encoded || !is_redactable_content_type(content_type) || status_has_no_body(status_line) {
        client
            .write_all(&buf)
            .map_err(|e| format!("failed forwarding passthrough response headers: {e}"))?;
        io::copy(upstream, client)
            .map_err(|e| format!("failed streaming passthrough response: {e}"))?;
        let _ = client.flush();
        return Ok(0);
    }

    let leftover = buf[header_end + 4..].to_vec();
    let is_sse = content_type.to_ascii_lowercase().contains("text/event-stream");
    let mut reader = BufReader::new(Cursor::new(leftover).chain(upstream));
    let mut total_redactions = 0usize;

    if is_chunked {
        let mut line_buf = Vec::new();
        if is_sse {
            const MAX_SSE_PENDING_BYTES: usize = 256 * 1024;
            const SSE_OVERLAP_BYTES: usize = 256;

            let out_head = build_response_headers(status_line, &headers, None, true);
            client
                .write_all(&out_head)
                .map_err(|e| format!("failed writing chunked response headers: {e}"))?;
            let _ = client.flush();

            let mut pending = Vec::new();
            loop {
                line_buf.clear();
                let n = reader
                    .read_until(b'\n', &mut line_buf)
                    .map_err(|e| format!("failed reading chunk size line: {e}"))?;
                if n == 0 {
                    if !pending.is_empty() {
                        let out_bytes = redact_bytes(&pending, &mut total_redactions);
                        write_http_chunk(client, &out_bytes)?;
                    }
                    break;
                }
                let size_line = String::from_utf8_lossy(&line_buf);
                let hex_part = size_line
                    .trim_end_matches(&['\r', '\n'][..])
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim();
                let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
                    if !pending.is_empty() {
                        write_http_chunk(client, &pending)?;
                        pending.clear();
                    }
                    client
                        .write_all(&line_buf)
                        .map_err(|e| format!("failed forwarding invalid chunk line: {e}"))?;
                    io::copy(&mut reader, client)
                        .map_err(|e| format!("failed streaming remainder of response: {e}"))?;
                    break;
                };
                if chunk_len == 0 {
                    loop {
                        line_buf.clear();
                        let tn = reader
                            .read_until(b'\n', &mut line_buf)
                            .map_err(|e| format!("failed reading chunk trailer: {e}"))?;
                        if tn == 0 || line_buf == b"\r\n" || line_buf == b"\n" {
                            break;
                        }
                    }
                    if !pending.is_empty() {
                        let out_bytes = redact_bytes(&pending, &mut total_redactions);
                        write_http_chunk(client, &out_bytes)?;
                    }
                    client
                        .write_all(b"0\r\n\r\n")
                        .map_err(|e| format!("failed writing terminating chunk: {e}"))?;
                    let _ = client.flush();
                    break;
                }
                if chunk_len > MAX_BODY_BYTES {
                    return Err(String::from("upstream chunk exceeds maximum allowed size"));
                }

                let mut data = vec![0u8; chunk_len];
                reader
                    .read_exact(&mut data)
                    .map_err(|e| format!("failed reading chunk payload: {e}"))?;
                let mut crlf = [0u8; 1];
                let read_end = reader
                    .read(&mut crlf)
                    .map_err(|e| format!("failed reading chunk delimiter: {e}"))?;
                if read_end == 1 && crlf[0] == b'\r' {
                    let mut lf = [0u8; 1];
                    let _ = reader.read(&mut lf);
                }

                pending.extend_from_slice(&data);
                if let Some(nl_pos) = pending.iter().rposition(|&b| b == b'\n') {
                    let out_bytes = redact_bytes(&pending[..=nl_pos], &mut total_redactions);
                    write_http_chunk(client, &out_bytes)?;
                    pending.drain(..=nl_pos);
                } else if pending.len() > MAX_SSE_PENDING_BYTES {
                    let mut split = pending.len() - SSE_OVERLAP_BYTES;
                    while split > 0 && (pending[split] & 0xC0) == 0x80 {
                        split -= 1;
                    }
                    if split > 0 {
                        let out_bytes = redact_bytes(&pending[..split], &mut total_redactions);
                        write_http_chunk(client, &out_bytes)?;
                        pending.drain(..split);
                    }
                }
            }
            return Ok(total_redactions);
        }

        // Non-SSE chunked response: buffer up to MAX_BODY_BYTES so secrets split across
        // arbitrary chunk boundaries are redacted cleanly before forwarding.
        let mut body = Vec::new();
        let mut passthrough = false;

        loop {
            line_buf.clear();
            let n = reader
                .read_until(b'\n', &mut line_buf)
                .map_err(|e| format!("failed reading chunk size line: {e}"))?;
            if n == 0 {
                if !passthrough {
                    let out_head = build_response_headers(status_line, &headers, None, true);
                    client
                        .write_all(&out_head)
                        .map_err(|e| format!("failed writing chunked response headers: {e}"))?;
                    let _ = client.flush();
                    let out_bytes = redact_bytes(&body, &mut total_redactions);
                    write_http_chunk(client, &out_bytes)?;
                }
                break;
            }
            let size_line = String::from_utf8_lossy(&line_buf);
            let hex_part = size_line
                .trim_end_matches(&['\r', '\n'][..])
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
                if !passthrough {
                    let out_head = build_response_headers(status_line, &headers, None, true);
                    client
                        .write_all(&out_head)
                        .map_err(|e| format!("failed writing chunked response headers: {e}"))?;
                    let _ = client.flush();
                    write_http_chunk(client, &body)?;
                    body.clear();
                }
                client
                    .write_all(&line_buf)
                    .map_err(|e| format!("failed forwarding invalid chunk line: {e}"))?;
                io::copy(&mut reader, client)
                    .map_err(|e| format!("failed streaming remainder of response: {e}"))?;
                break;
            };
            if chunk_len == 0 {
                loop {
                    line_buf.clear();
                    let tn = reader
                        .read_until(b'\n', &mut line_buf)
                        .map_err(|e| format!("failed reading chunk trailer: {e}"))?;
                    if tn == 0 || line_buf == b"\r\n" || line_buf == b"\n" {
                        break;
                    }
                }
                if !passthrough {
                    let out_head = build_response_headers(status_line, &headers, None, true);
                    client
                        .write_all(&out_head)
                        .map_err(|e| format!("failed writing chunked response headers: {e}"))?;
                    let _ = client.flush();
                    let out_bytes = redact_bytes(&body, &mut total_redactions);
                    write_http_chunk(client, &out_bytes)?;
                }
                client
                    .write_all(b"0\r\n\r\n")
                    .map_err(|e| format!("failed writing terminating chunk: {e}"))?;
                let _ = client.flush();
                break;
            }
            if chunk_len > MAX_BODY_BYTES {
                return Err(String::from("upstream chunk exceeds maximum allowed size"));
            }

            let mut data = vec![0u8; chunk_len];
            reader
                .read_exact(&mut data)
                .map_err(|e| format!("failed reading chunk payload: {e}"))?;
            let mut crlf = [0u8; 1];
            let read_end = reader
                .read(&mut crlf)
                .map_err(|e| format!("failed reading chunk delimiter: {e}"))?;
            if read_end == 1 && crlf[0] == b'\r' {
                let mut lf = [0u8; 1];
                let _ = reader.read(&mut lf);
            }

            if !passthrough && body.len().saturating_add(chunk_len) <= MAX_BODY_BYTES {
                body.extend_from_slice(&data);
            } else {
                if !passthrough {
                    let out_head = build_response_headers(status_line, &headers, None, true);
                    client
                        .write_all(&out_head)
                        .map_err(|e| format!("failed writing chunked response headers: {e}"))?;
                    let _ = client.flush();
                    write_http_chunk(client, &body)?;
                    body.clear();
                    passthrough = true;
                }
                write_http_chunk(client, &data)?;
            }
        }
        return Ok(total_redactions);
    }

    if let Some(len) = content_length
        && len <= MAX_BODY_BYTES
    {
        let mut body = Vec::with_capacity(len);
        (&mut reader)
            .take(len as u64)
            .read_to_end(&mut body)
            .map_err(|e| format!("failed reading response body: {e}"))?;

        let out_body = match std::str::from_utf8(&body) {
            Ok(text) => {
                let red = redact::redact(text);
                total_redactions += red.count;
                red.text.into_bytes()
            }
            Err(_) => body,
        };

        let out_head = build_response_headers(status_line, &headers, Some(out_body.len()), false);
        client
            .write_all(&out_head)
            .and_then(|()| client.write_all(&out_body))
            .map_err(|e| format!("failed writing redacted response: {e}"))?;
        let _ = client.flush();
        return Ok(total_redactions);
    }

    if is_sse {
        let out_head = build_response_headers(status_line, &headers, None, false);
        client
            .write_all(&out_head)
            .map_err(|e| format!("failed writing SSE response headers: {e}"))?;
        let _ = client.flush();

        let mut line = String::new();
        loop {
            line.clear();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| format!("failed reading SSE line: {e}"))?;
            if n == 0 {
                break;
            }
            let red = redact::redact(&line);
            total_redactions += red.count;
            client
                .write_all(red.text.as_bytes())
                .map_err(|e| format!("failed writing redacted SSE line: {e}"))?;
            let _ = client.flush();
        }
        return Ok(total_redactions);
    }

    let mut body = Vec::new();
    (&mut reader)
        .take((MAX_BODY_BYTES + 1) as u64)
        .read_to_end(&mut body)
        .map_err(|e| format!("failed reading response body: {e}"))?;

    if body.len() <= MAX_BODY_BYTES {
        let out_body = match std::str::from_utf8(&body) {
            Ok(text) => {
                let red = redact::redact(text);
                total_redactions += red.count;
                red.text.into_bytes()
            }
            Err(_) => body,
        };
        let out_head = build_response_headers(status_line, &headers, Some(out_body.len()), false);
        client
            .write_all(&out_head)
            .and_then(|()| client.write_all(&out_body))
            .map_err(|e| format!("failed writing redacted response: {e}"))?;
        let _ = client.flush();
        Ok(total_redactions)
    } else {
        let out_head = build_response_headers(status_line, &headers, None, false);
        client
            .write_all(&out_head)
            .and_then(|()| client.write_all(&body))
            .map_err(|e| format!("failed forwarding large response: {e}"))?;
        io::copy(&mut reader, client)
            .map_err(|e| format!("failed streaming remainder of large response: {e}"))?;
        let _ = client.flush();
        Ok(0)
    }
}

pub fn handle_connection(mut client: TcpStream, config: &ProxyConfig) -> Result<(), String> {
    let _ = client.set_read_timeout(Some(Duration::from_secs(30)));

    let req = match read_request(&mut client) {
        Ok(req) => req,
        Err(HttpError::Eof) => return Ok(()),
        Err(HttpError::ChunkedNotSupported) => {
            return write_json_error(
                &mut client,
                "411 Length Required",
                "chunked transfer encoding is not supported; send Content-Length",
                "guardrail_error",
            );
        }
        Err(HttpError::TooLarge(msg)) => {
            return write_json_error(&mut client, "413 Payload Too Large", &msg, "guardrail_error");
        }
        Err(HttpError::BadRequest(msg)) => {
            return write_json_error(&mut client, "400 Bad Request", &msg, "guardrail_error");
        }
        Err(HttpError::Io(msg)) => return Err(msg),
    };

    let (body_bytes, redaction_count, score, hits) = match std::str::from_utf8(&req.body) {
        Ok(text) => {
            let red = redact::redact(text);
            let rep = inject::score(text);
            (red.text.into_bytes(), red.count, rep.score, rep.hits)
        }
        Err(_) => (req.body.clone(), 0, 0, Vec::new()),
    };

    eprintln!(
        "{} {} redactions={redaction_count} score={score}",
        req.method, req.target
    );

    if config.mode == Mode::Block && score >= config.threshold {
        let hits_joined = hits.join(", ");
        let msg = format!("guardrail-rs blocked: {hits_joined}");
        return write_json_error(&mut client, "403 Forbidden", &msg, "guardrail_block");
    }

    let addr = config
        .upstream
        .connect_addr()
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve upstream: {e}"))?
        .next()
        .ok_or_else(|| String::from("upstream resolved to no addresses"))?;

    let mut upstream = match TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
        Ok(s) => s,
        Err(err) => {
            return write_json_error(
                &mut client,
                "502 Bad Gateway",
                &format!("upstream connection failed: {err}"),
                "guardrail_error",
            );
        }
    };

    let score_header = if config.mode == Mode::Warn {
        Some(score)
    } else {
        None
    };

    let outgoing = build_upstream_request(&req, &config.upstream, &body_bytes, score_header);
    upstream
        .write_all(&outgoing)
        .map_err(|e| format!("failed writing to upstream: {e}"))?;
    let _ = upstream.flush();

    if config.redact_response {
        let resp_redactions = forward_redacted_response(&mut upstream, &mut client)?;
        if resp_redactions > 0 {
            eprintln!("response redactions={resp_redactions}");
        }
    } else {
        io::copy(&mut upstream, &mut client)
            .map_err(|e| format!("failed streaming upstream response: {e}"))?;
        let _ = client.flush();
    }
    Ok(())
}
