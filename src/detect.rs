use std::cmp::Reverse;
use std::sync::OnceLock;

use regex::Regex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    AwsKey,
    GitHubToken,
    AnthropicKey,
    OpenAiKey,
    GoogleKey,
    SlackToken,
    ConnectionString,
    Jwt,
    PrivateKey,
    Email,
    CreditCard,
    Iban,
    NationalId,
    WindowsUser,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::AwsKey => "aws_key",
            Kind::GitHubToken => "github_token",
            Kind::AnthropicKey => "anthropic_key",
            Kind::OpenAiKey => "openai_key",
            Kind::GoogleKey => "google_key",
            Kind::SlackToken => "slack_token",
            Kind::ConnectionString => "connection_string",
            Kind::Jwt => "jwt",
            Kind::PrivateKey => "private_key",
            Kind::Email => "email",
            Kind::CreditCard => "credit_card",
            Kind::Iban => "iban",
            Kind::NationalId => "national_id",
            Kind::WindowsUser => "user",
        }
    }

    fn priority(self) -> u8 {
        match self {
            Kind::PrivateKey => 0,
            Kind::AnthropicKey => 1,
            Kind::OpenAiKey => 2,
            Kind::GitHubToken => 3,
            Kind::AwsKey => 4,
            Kind::GoogleKey => 5,
            Kind::SlackToken => 6,
            Kind::ConnectionString => 7,
            Kind::Jwt => 8,
            Kind::WindowsUser => 9,
            Kind::Iban => 10,
            Kind::CreditCard => 11,
            Kind::NationalId => 12,
            Kind::Email => 13,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding {
    pub kind: Kind,
    pub start: usize,
    pub end: usize,
}

struct Matchers {
    private_key: Regex,
    anthropic: Regex,
    openai: Regex,
    github_classic: Regex,
    github_pat: Regex,
    aws: Regex,
    google: Regex,
    slack: Regex,
    connection_string: Regex,
    jwt: Regex,
    windows_user: Regex,
    iban: Regex,
    credit_card: Regex,
    national_id: Regex,
    email: Regex,
}

fn compile(pattern: &str) -> Regex {
    // All patterns are static, tested literals.
    match Regex::new(pattern) {
        Ok(re) => re,
        Err(err) => panic!("invalid built-in regex `{pattern}`: {err}"),
    }
}

fn matchers() -> &'static Matchers {
    static MATCHERS: OnceLock<Matchers> = OnceLock::new();
    MATCHERS.get_or_init(|| Matchers {
        private_key: compile(
            r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----|-----BEGIN [A-Z ]*PRIVATE KEY-----",
        ),
        anthropic: compile(r"sk-ant-[A-Za-z0-9_-]{20,}"),
        openai: compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}"),
        github_classic: compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),
        github_pat: compile(r"github_pat_[A-Za-z0-9_]{22,}"),
        aws: compile(r"AKIA[0-9A-Z]{16}"),
        google: compile(r"AIza[0-9A-Za-z_-]{35}"),
        slack: compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
        connection_string: compile(
            r#"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^\s"'<>\\]*:[^\s"'<>\\]+@[^\s"'<>\\]+"#,
        ),
        jwt: compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        windows_user: compile(r#"(?i)[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)([^\\/"'\s<>{}\[\]|?*:,;]+)"#),
        iban: compile(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}"),
        credit_card: compile(r"\d(?:[ -]?\d){12,18}"),
        national_id: compile(r"\d{11}"),
        email: compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    })
}

fn is_alnum_bounded(text: &str, start: usize, end: usize) -> bool {
    let prev_ok = text[..start]
        .chars()
        .next_back()
        .is_none_or(|c| !c.is_ascii_alphanumeric());
    let next_ok = text[end..]
        .chars()
        .next()
        .is_none_or(|c| !c.is_ascii_alphanumeric());
    prev_ok && next_ok
}

fn is_digit_bounded(text: &str, start: usize, end: usize) -> bool {
    let prev_ok = text[..start]
        .chars()
        .next_back()
        .is_none_or(|c| !c.is_ascii_digit());
    let next_ok = text[end..]
        .chars()
        .next()
        .is_none_or(|c| !c.is_ascii_digit());
    prev_ok && next_ok
}

fn luhn_valid(raw: &str) -> bool {
    let mut digits = Vec::with_capacity(19);
    for b in raw.bytes() {
        if b.is_ascii_digit() {
            digits.push(u32::from(b - b'0'));
        }
    }
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut val = d;
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn iban_valid(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < 15 || bytes.len() > 34 {
        return false;
    }
    let mut rem = 0u32;
    for &b in bytes[4..].iter().chain(&bytes[..4]) {
        if b.is_ascii_digit() {
            rem = (rem * 10 + u32::from(b - b'0')) % 97;
        } else if b.is_ascii_uppercase() {
            let val = u32::from(b - b'A' + 10);
            rem = (rem * 10 + val / 10) % 97;
            rem = (rem * 10 + val % 10) % 97;
        } else {
            return false;
        }
    }
    rem == 1
}

/// Checksum-verified 11-digit national ID (TR) for outbound PII redaction only.
fn national_id_valid(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 11 || bytes[0] == b'0' {
        return false;
    }
    let mut d = [0i32; 11];
    for (i, &b) in bytes.iter().enumerate() {
        if !b.is_ascii_digit() {
            return false;
        }
        d[i] = i32::from(b - b'0');
    }
    let odd = d[0] + d[2] + d[4] + d[6] + d[8];
    let even = d[1] + d[3] + d[5] + d[7];
    let d10 = (odd * 7 - even).rem_euclid(10);
    let d11 = d[..10].iter().sum::<i32>().rem_euclid(10);
    d[9] == d10 && d[10] == d11
}

fn push_alnum_matches(out: &mut Vec<Finding>, re: &Regex, input: &str, kind: Kind) {
    for m in re.find_iter(input) {
        if is_alnum_bounded(input, m.start(), m.end()) {
            out.push(Finding {
                kind,
                start: m.start(),
                end: m.end(),
            });
        }
    }
}

/// Scans `input` for secrets, PII, and Windows user paths.
/// Returns non-overlapping findings sorted by byte start offset.
pub fn scan(input: &str) -> Vec<Finding> {
    let m = matchers();
    let mut candidates = Vec::new();

    for mat in m.private_key.find_iter(input) {
        candidates.push(Finding {
            kind: Kind::PrivateKey,
            start: mat.start(),
            end: mat.end(),
        });
    }

    // Check Anthropic before OpenAI so `sk-ant-...` keeps its specific kind.
    push_alnum_matches(&mut candidates, &m.anthropic, input, Kind::AnthropicKey);
    push_alnum_matches(&mut candidates, &m.openai, input, Kind::OpenAiKey);
    push_alnum_matches(&mut candidates, &m.github_classic, input, Kind::GitHubToken);
    push_alnum_matches(&mut candidates, &m.github_pat, input, Kind::GitHubToken);
    push_alnum_matches(&mut candidates, &m.aws, input, Kind::AwsKey);
    push_alnum_matches(&mut candidates, &m.google, input, Kind::GoogleKey);
    push_alnum_matches(&mut candidates, &m.slack, input, Kind::SlackToken);
    for mat in m.connection_string.find_iter(input) {
        candidates.push(Finding {
            kind: Kind::ConnectionString,
            start: mat.start(),
            end: mat.end(),
        });
    }
    push_alnum_matches(&mut candidates, &m.jwt, input, Kind::Jwt);

    for caps in m.windows_user.captures_iter(input) {
        if let (Some(full), Some(user)) = (caps.get(0), caps.get(1)) {
            let prev_ok = input[..full.start()]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_ascii_alphanumeric());
            if prev_ok {
                candidates.push(Finding {
                    kind: Kind::WindowsUser,
                    start: user.start(),
                    end: user.end(),
                });
            }
        }
    }

    for mat in m.iban.find_iter(input) {
        if is_alnum_bounded(input, mat.start(), mat.end()) && iban_valid(mat.as_str()) {
            candidates.push(Finding {
                kind: Kind::Iban,
                start: mat.start(),
                end: mat.end(),
            });
        }
    }

    for mat in m.credit_card.find_iter(input) {
        if is_digit_bounded(input, mat.start(), mat.end()) && luhn_valid(mat.as_str()) {
            candidates.push(Finding {
                kind: Kind::CreditCard,
                start: mat.start(),
                end: mat.end(),
            });
        }
    }

    for mat in m.national_id.find_iter(input) {
        if is_digit_bounded(input, mat.start(), mat.end()) && national_id_valid(mat.as_str()) {
            candidates.push(Finding {
                kind: Kind::NationalId,
                start: mat.start(),
                end: mat.end(),
            });
        }
    }

    for mat in m.email.find_iter(input) {
        candidates.push(Finding {
            kind: Kind::Email,
            start: mat.start(),
            end: mat.end(),
        });
    }

    candidates.sort_by_key(|f| (f.start, f.kind.priority(), Reverse(f.end)));

    let mut result = Vec::with_capacity(candidates.len());
    let mut last_end = 0usize;
    for finding in candidates {
        if finding.start >= last_end {
            last_end = finding.end;
            result.push(finding);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_valid_and_rejects_invalid_national_id() {
        let found = scan("id=10000000146");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, Kind::NationalId);
        assert_eq!(&"id=10000000146"[found[0].start..found[0].end], "10000000146");

        assert!(scan("id=10000000147").is_empty());

        // Negative difference before mod 10 check: odd*7=14, even=36 => -22 rem_euclid 10 == 8
        let neg = scan("19090909186");
        assert_eq!(neg.len(), 1);
        assert_eq!(neg[0].kind, Kind::NationalId);

        assert!(scan("00000000000").is_empty());
        assert!(scan("910000000146").is_empty());
    }

    #[test]
    fn detects_valid_and_rejects_invalid_credit_card() {
        let plain = scan("card:4111111111111111");
        assert_eq!(plain.len(), 1);
        assert_eq!(plain[0].kind, Kind::CreditCard);

        let dashed = scan("4111-1111-1111-1111");
        assert_eq!(dashed.len(), 1);
        assert_eq!(dashed[0].kind, Kind::CreditCard);

        let spaced = scan("4111 1111 1111 1111");
        assert_eq!(spaced.len(), 1);
        assert_eq!(spaced[0].kind, Kind::CreditCard);

        assert!(scan("4111111111111112").is_empty());
        // 20 digits exceeds the 13..=19 credit card range and must not partially match.
        assert!(scan("41111111111111110000").is_empty());
    }

    #[test]
    fn detects_valid_and_rejects_invalid_iban() {
        let ok = scan("IBAN \"GB82WEST12345698765432\"");
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].kind, Kind::Iban);
        assert_eq!(
            &"IBAN \"GB82WEST12345698765432\""[ok[0].start..ok[0].end],
            "GB82WEST12345698765432"
        );

        assert!(scan("GB82WEST12345698765431").is_empty());
    }

    #[test]
    fn detects_api_keys_and_tokens() {
        let aws = scan("{\"aws\":\"AKIAIOSFODNN7EXAMPLE\"}");
        assert_eq!(aws.len(), 1);
        assert_eq!(aws[0].kind, Kind::AwsKey);

        let gh_classic = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        assert_eq!(scan(&gh_classic)[0].kind, Kind::GitHubToken);

        let gh_pat = format!("github_pat_{}", "aB1_cD2_eF3_gH4_iJ5_kL");
        assert_eq!(scan(&gh_pat)[0].kind, Kind::GitHubToken);

        let anthropic = "sk-ant-api03-1234567890abcdefghij1234";
        let anth_found = scan(&format!("\"{anthropic}\""));
        assert_eq!(anth_found.len(), 1);
        assert_eq!(anth_found[0].kind, Kind::AnthropicKey);

        let openai_proj = "sk-proj-1234567890abcdefghij1234";
        assert_eq!(scan(openai_proj)[0].kind, Kind::OpenAiKey);

        let openai = "sk-1234567890abcdefghij1234";
        assert_eq!(scan(openai)[0].kind, Kind::OpenAiKey);

        let google = format!("AIza{}", "0123456789abcdefghijklmnopqrstuvwxy");
        assert_eq!(scan(&google)[0].kind, Kind::GoogleKey);

        let slack = "xoxb-1234567890-abcdef";
        assert_eq!(scan(slack)[0].kind, Kind::SlackToken);

        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        assert_eq!(scan(jwt)[0].kind, Kind::Jwt);

        let pem = "-----BEGIN RSA PRIVATE KEY-----";
        assert_eq!(scan(pem)[0].kind, Kind::PrivateKey);

        let email = "contact: dev.team@example.org,";
        let email_found = scan(email);
        assert_eq!(email_found.len(), 1);
        assert_eq!(email_found[0].kind, Kind::Email);
        assert_eq!(
            &email[email_found[0].start..email_found[0].end],
            "dev.team@example.org"
        );
    }

    #[test]
    fn detects_only_username_segment_in_windows_paths() {
        let escaped = r"C:\\Users\\alice\\docs";
        let f = scan(escaped);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, Kind::WindowsUser);
        assert_eq!(&escaped[f[0].start..f[0].end], "alice");

        let single = r"C:\Users\alice\docs";
        let f2 = scan(single);
        assert_eq!(f2.len(), 1);
        assert_eq!(&single[f2[0].start..f2[0].end], "alice");

        let forward = "D:/Users/bob/notes.md";
        let f3 = scan(forward);
        assert_eq!(f3.len(), 1);
        assert_eq!(&forward[f3[0].start..f3[0].end], "bob");
    }

    #[test]
    fn detects_full_multiline_pem_and_standalone_header() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIE...SECRET...\n-----END RSA PRIVATE KEY-----";
        let found = scan(pem);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, Kind::PrivateKey);
        assert_eq!(&pem[found[0].start..found[0].end], pem);

        let standalone = "-----BEGIN OPENSSH PRIVATE KEY-----";
        let found_header = scan(standalone);
        assert_eq!(found_header.len(), 1);
        assert_eq!(found_header[0].kind, Kind::PrivateKey);
        assert_eq!(&standalone[found_header[0].start..found_header[0].end], standalone);
    }

    #[test]
    fn detects_connection_strings_over_email_and_ignores_passwordless() {
        let pg = "DB=postgres://admin:s3cr3tPass99@db.internal.corp";
        let found = scan(pg);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, Kind::ConnectionString);
        assert_eq!(
            &pg[found[0].start..found[0].end],
            "postgres://admin:s3cr3tPass99@db.internal.corp"
        );

        let mongo = scan("mongodb+srv://u:p@cluster.example.net/db");
        assert_eq!(mongo.len(), 1);
        assert_eq!(mongo[0].kind, Kind::ConnectionString);

        let redis = scan("redis://:secret@127.0.0.1:6379");
        assert_eq!(redis.len(), 1);
        assert_eq!(redis[0].kind, Kind::ConnectionString);

        assert!(scan("postgres://localhost/mydb").is_empty());
    }

    #[test]
    fn returns_sorted_non_overlapping_findings() {
        let text = "a@b.co sk-ant-api03-1234567890abcdefghij1234 AKIAIOSFODNN7EXAMPLE";
        let found = scan(text);
        assert_eq!(found.len(), 3);
        for pair in found.windows(2) {
            assert!(pair[0].end <= pair[1].start);
        }
        assert_eq!(found[1].kind, Kind::AnthropicKey);
    }
}
