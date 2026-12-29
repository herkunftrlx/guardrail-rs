use crate::detect;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redacted {
    pub text: String,
    pub count: usize,
}

/// Replaces every detected secret/PII span with `[REDACTED:<kind>]`.
/// Replacements never contain `"` or `\`, keeping JSON bodies syntactically intact.
pub fn redact(input: &str) -> Redacted {
    let findings = detect::scan(input);
    if findings.is_empty() {
        return Redacted {
            text: input.to_string(),
            count: 0,
        };
    }

    let mut out = String::with_capacity(input.len() + findings.len() * 16);
    let mut cursor = 0usize;
    for finding in &findings {
        out.push_str(&input[cursor..finding.start]);
        out.push_str("[REDACTED:");
        out.push_str(finding.kind.as_str());
        out.push(']');
        cursor = finding.end;
    }
    out.push_str(&input[cursor..]);

    Redacted {
        text: out,
        count: findings.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_windows_user_path_preserving_separators() {
        let input = r"C:\\Users\\alice\\x";
        let out = redact(input);
        assert_eq!(out.count, 1);
        assert_eq!(out.text, r"C:\\Users\\[REDACTED:user]\\x");
    }

    #[test]
    fn redacts_json_body_keeping_balanced_quotes() {
        let input = r#"{"key":"AKIAIOSFODNN7EXAMPLE","path":"C:\\Users\\alice\\x"}"#;
        let out = redact(input);
        assert_eq!(out.count, 2);
        assert_eq!(
            out.text,
            r#"{"key":"[REDACTED:aws_key]","path":"C:\\Users\\[REDACTED:user]\\x"}"#
        );
        assert_eq!(out.text.matches('"').count() % 2, 0);
        assert!(!out.text.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!out.text.contains("alice"));
    }

    #[test]
    fn redacts_multiline_and_json_escaped_pem_blocks() {
        let pem = "before\n-----BEGIN RSA PRIVATE KEY-----\nMIIE...SECRET...\n-----END RSA PRIVATE KEY-----\nafter";
        let out = redact(pem);
        assert_eq!(out.count, 1);
        assert_eq!(out.text, "before\n[REDACTED:private_key]\nafter");
        assert!(!out.text.contains("MIIE...SECRET..."));
        assert!(!out.text.contains("END"));

        let json = r#"{"pem":"-----BEGIN RSA PRIVATE KEY-----\nMIIE...SECRET...\n-----END RSA PRIVATE KEY-----"}"#;
        let out_json = redact(json);
        assert_eq!(out_json.count, 1);
        assert_eq!(out_json.text, r#"{"pem":"[REDACTED:private_key]"}"#);
        assert_eq!(out_json.text.matches('"').count() % 2, 0);
        assert!(!out_json.text.contains("MIIE...SECRET..."));
        assert!(!out_json.text.contains("END"));
    }
}
