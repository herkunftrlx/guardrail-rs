use std::io::Read;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub host: String,
    pub port: u16,
    pub base_path: String,
}

impl Upstream {
    pub fn host_header(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn connect_addr(&self) -> String {
        self.host_header()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub target: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    ChunkedNotSupported,
    BadRequest(String),
    TooLarge(String),
    Io(String),
    Eof,
}

pub fn parse_upstream(raw: &str) -> Result<Upstream, String> {
    let trimmed = raw.trim();
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("HTTP://"))
    else {
        return Err(format!(
            "only http:// upstreams are supported (got '{trimmed}')"
        ));
    };

    let (authority, base_path) = match rest.find('/') {
        Some(idx) => {
            let bp = rest[idx..].trim_end_matches('/');
            (&rest[..idx], bp.to_string())
        }
        None => (rest, String::new()),
    };

    if authority.is_empty() {
        return Err(String::from("upstream host is empty"));
    }

    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let end = after_bracket
            .find(']')
            .ok_or_else(|| String::from("unclosed IPv6 bracket in upstream"))?;
        let host = &after_bracket[..end];
        let tail = &after_bracket[end + 1..];
        let port = if tail.is_empty() {
            80
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("invalid upstream port '{p}'"))?
        } else {
            return Err(format!("invalid upstream authority '{authority}'"));
        };
        (host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("invalid upstream port '{p}'"))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 80)
    };

    if host.is_empty() {
        return Err(String::from("upstream host is empty"));
    }

    Ok(Upstream {
        host,
        port,
        base_path,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub fn read_request<R: Read>(reader: &mut R) -> Result<HttpRequest, HttpError> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(HttpError::TooLarge(String::from("HTTP headers too large")));
        }
        let n = reader
            .read(&mut chunk)
            .map_err(|e| HttpError::Io(e.to_string()))?;
        if n == 0 {
            if buf.is_empty() {
                return Err(HttpError::Eof);
            }
            return Err(HttpError::BadRequest(String::from(
                "unexpected EOF while reading headers",
            )));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| HttpError::BadRequest(String::from("headers are not valid UTF-8")))?;

    let mut lines = head.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| HttpError::BadRequest(String::from("missing request line")))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| HttpError::BadRequest(String::from("missing HTTP method")))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| HttpError::BadRequest(String::from("missing HTTP target")))?
        .to_string();
    let version = parts
        .next()
        .ok_or_else(|| HttpError::BadRequest(String::from("missing HTTP version")))?
        .to_string();
    if parts.next().is_some() || !version.starts_with("HTTP/") {
        return Err(HttpError::BadRequest(String::from("malformed request line")));
    }

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(HttpError::BadRequest(format!("malformed header: {line}")));
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
        if name.eq_ignore_ascii_case("content-length") {
            let parsed = value
                .parse::<usize>()
                .map_err(|_| HttpError::BadRequest(String::from("invalid Content-Length")))?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(HttpError::BadRequest(String::from(
                    "conflicting Content-Length headers",
                )));
            }
            content_length = Some(parsed);
        }
        headers.push((name.to_string(), value.to_string()));
    }

    if is_chunked {
        return Err(HttpError::ChunkedNotSupported);
    }

    let body_len = content_length.unwrap_or(0);
    if body_len > MAX_BODY_BYTES {
        return Err(HttpError::TooLarge(String::from("request body too large")));
    }

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(body_len);
    let already_read = buf.len().saturating_sub(body_start);
    let take = already_read.min(body_len);
    body.extend_from_slice(&buf[body_start..body_start + take]);

    if body.len() < body_len {
        let remaining = body_len - body.len();
        let start = body.len();
        body.resize(body_len, 0);
        reader
            .read_exact(&mut body[start..start + remaining])
            .map_err(|e| HttpError::Io(format!("failed to read body: {e}")))?;
    }

    Ok(HttpRequest {
        method,
        target,
        version,
        headers,
        body,
    })
}

pub fn build_upstream_request(
    req: &HttpRequest,
    upstream: &Upstream,
    body: &[u8],
    score_header: Option<u8>,
) -> Vec<u8> {
    let target = if upstream.base_path.is_empty() {
        req.target.clone()
    } else if req.target.starts_with('/') {
        format!("{}{}", upstream.base_path, req.target)
    } else {
        format!("{}/{}", upstream.base_path, req.target)
    };

    let mut head = String::with_capacity(256 + req.headers.len() * 48);
    head.push_str(&req.method);
    head.push(' ');
    head.push_str(&target);
    head.push(' ');
    head.push_str(&req.version);
    head.push_str("\r\n");

    head.push_str("Host: ");
    head.push_str(&upstream.host_header());
    head.push_str("\r\n");

    let mut has_content_length = false;
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
            continue;
        }
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("x-guardrail-score")
            || k.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }

    if let Some(score) = score_header {
        head.push_str(&format!("X-Guardrail-Score: {score}\r\n"));
    }

    let is_bodyless_method = req.method.eq_ignore_ascii_case("GET")
        || req.method.eq_ignore_ascii_case("HEAD")
        || req.method.eq_ignore_ascii_case("DELETE")
        || req.method.eq_ignore_ascii_case("OPTIONS");
    if !body.is_empty() || !is_bodyless_method || has_content_length {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");

    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn parses_http_upstream_and_rejects_https() {
        let u = parse_upstream("http://127.0.0.1:1234").unwrap();
        assert_eq!(u.host, "127.0.0.1");
        assert_eq!(u.port, 1234);
        assert_eq!(u.base_path, "");

        let u2 = parse_upstream("http://localhost/v1").unwrap();
        assert_eq!(u2.host, "localhost");
        assert_eq!(u2.port, 80);
        assert_eq!(u2.base_path, "/v1");

        assert!(parse_upstream("https://example.com").is_err());
    }

    #[test]
    fn rejects_chunked_requests_with_typed_error() {
        let raw = b"POST /v1/chat HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let err = read_request(&mut Cursor::new(&raw[..])).unwrap_err();
        assert_eq!(err, HttpError::ChunkedNotSupported);
    }

    #[test]
    fn parses_request_and_rewrites_headers_with_new_content_length() {
        let raw = b"POST /v1/chat HTTP/1.1\r\nHost: old\r\nContent-Type: application/json\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello";
        let req = read_request(&mut Cursor::new(&raw[..])).unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.target, "/v1/chat");
        assert_eq!(req.body, b"hello");

        let upstream = Upstream {
            host: String::from("127.0.0.1"),
            port: 1234,
            base_path: String::new(),
        };
        let built = build_upstream_request(&req, &upstream, b"hi!", Some(42));
        let text = String::from_utf8(built).unwrap();
        assert!(text.starts_with("POST /v1/chat HTTP/1.1\r\n"));
        assert!(text.contains("Host: 127.0.0.1:1234\r\n"));
        assert!(text.contains("Content-Length: 3\r\n"));
        assert!(text.contains("Connection: close\r\n"));
        assert!(text.contains("X-Guardrail-Score: 42\r\n"));
        assert!(!text.contains("Host: old"));
        assert!(!text.contains("keep-alive"));
        assert!(text.ends_with("\r\n\r\nhi!"));
    }

    #[test]
    fn omits_content_length_for_empty_get_without_incoming_header() {
        let raw = b"GET /v1/models HTTP/1.1\r\nHost: old\r\n\r\n";
        let req = read_request(&mut Cursor::new(&raw[..])).unwrap();
        let upstream = Upstream {
            host: String::from("127.0.0.1"),
            port: 1234,
            base_path: String::new(),
        };
        let built = build_upstream_request(&req, &upstream, b"", None);
        let text = String::from_utf8(built).unwrap();
        assert!(text.starts_with("GET /v1/models HTTP/1.1\r\n"));
        assert!(
            !text.to_ascii_lowercase().contains("content-length:"),
            "unexpected Content-Length in GET request:\n{text}"
        );
    }
}
