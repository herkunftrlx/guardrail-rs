use std::io::{self, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::thread;
use std::time::Duration;

use crate::http::{HttpError, Upstream, build_upstream_request, json_escape, read_request};
use crate::inject;
use crate::redact;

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

    io::copy(&mut upstream, &mut client)
        .map_err(|e| format!("failed streaming upstream response: {e}"))?;
    let _ = client.flush();
    Ok(())
}
