//! A draft as RFC 5322 and MIME: checked addresses, header fields folded and
//! RFC 2047 encoded where they are not plain ASCII, and a plain-text UTF-8
//! body, 7bit when it can be and quoted-printable otherwise. Every line ends
//! in CRLF. Any adapter that saves a raw message uses this.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};

/// The most recipients a draft takes, To and Cc together.
pub const MAX_RECIPIENTS: usize = 100;
/// The longest display name taken, in characters.
const MAX_NAME: usize = 200;
/// The longest address taken, in bytes (RFC 5321's path limit).
const MAX_ADDRESS: usize = 254;
/// Where a header line is folded when it can be.
const FOLD_AT: usize = 78;
/// The most bytes of UTF-8 one encoded word carries: 45 bytes are 60 base64
/// characters, and with `=?UTF-8?B?` and `?=` the word stays within the 75
/// RFC 2047 allows.
const WORD_BYTES: usize = 45;
/// The most References kept: the first (the conversation's root) and the
/// newest, as RFC 5322 suggests trimming a long chain.
const MAX_REFERENCES: usize = 20;
/// The domain a Message-ID is minted on when the account's login is not an
/// address. `.invalid` is reserved, so it is never anyone's.
pub const NEUTRAL_DOMAIN: &str = "mail-review.invalid";

/// One mailbox: an address and, when given, the name shown with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub name: Option<String>,
    pub addr: String,
}

impl Address {
    /// As a person reads it: `addr`, or `Name <addr>` with the name quoted
    /// when it holds characters a header would otherwise misread.
    pub fn shown(&self) -> String {
        match &self.name {
            None => self.addr.clone(),
            Some(n) if n.chars().all(|c| is_atext(c) || c == ' ' || !c.is_ascii()) => {
                format!("{n} <{}>", self.addr)
            }
            Some(n) => format!("{} <{}>", quote(n), self.addr),
        }
    }

    /// The domain of the address.
    pub fn domain(&self) -> &str {
        self.addr.rsplit_once('@').map_or("", |(_, d)| d)
    }

    /// The header tokens this mailbox is written as.
    fn tokens(&self) -> Vec<String> {
        let mut out = match &self.name {
            None => Vec::new(),
            Some(n) if is_phrase(n) && !n.contains("=?") => {
                n.split_whitespace().map(str::to_string).collect()
            }
            Some(n) if n.chars().all(|c| (' '..='~').contains(&c)) => vec![quote(n)],
            Some(n) => encoded_words(n),
        };
        out.push(format!("<{}>", self.addr));
        out
    }
}

/// RFC 5322 atext, the characters a name can hold unquoted.
fn is_atext(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~".contains(c)
}

fn is_phrase(s: &str) -> bool {
    s.chars().all(|c| is_atext(c) || c == ' ')
}

fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// A list of recipients: each entry one address or several separated by
/// commas, as `ada@example.com`, `Ada Lovelace <ada@example.com>` or
/// `"Lovelace, Ada" <ada@example.com>`. The entries are read as one list,
/// so an entry cut at a comma inside a quoted name still reads whole.
pub fn addresses(entries: &[String]) -> Result<Vec<Address>, String> {
    let joined = entries.join(", ");
    let mut out = Vec::new();
    for piece in split_list(&joined)? {
        let piece = piece.trim();
        if piece.is_empty() {
            continue;
        }
        out.push(mailbox(piece)?);
    }
    Ok(out)
}

/// `s` cut at the commas outside quotes and angle brackets.
fn split_list(s: &str) -> Result<Vec<&str>, String> {
    let (mut pieces, mut start) = (Vec::new(), 0);
    let (mut quoted, mut escaped, mut angle) = (false, false, false);
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            '<' if !quoted => angle = true,
            '>' if !quoted => angle = false,
            ',' if !quoted && !angle => {
                pieces.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if quoted {
        return Err(format!("{s:?} has a quote that is not closed"));
    }
    pieces.push(&s[start..]);
    Ok(pieces)
}

fn mailbox(piece: &str) -> Result<Address, String> {
    if piece.chars().any(char::is_control) {
        return Err(format!("{piece:?} holds a line break or control character"));
    }
    let bad = |why: &str| format!("{piece:?} is not an address ({why})");
    let (name, addr) = match piece.rfind('<') {
        None => (None, piece),
        Some(at) => {
            let addr = piece[at + 1..]
                .strip_suffix('>')
                .ok_or_else(|| bad("text after the closing '>', or no '>'"))?;
            let raw = piece[..at].trim();
            let name = match raw.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
                Some(inner) => unquote(inner),
                None if raw.contains('"') => return Err(bad("a name only partly quoted")),
                None => raw.split_whitespace().collect::<Vec<_>>().join(" "),
            };
            ((!name.is_empty()).then_some(name), addr.trim())
        }
    };
    if let Some(n) = &name
        && n.chars().count() > MAX_NAME
    {
        return Err(bad(&format!(
            "the name is longer than {MAX_NAME} characters"
        )));
    }
    check_addr(addr).map_err(|why| bad(&why))?;
    Ok(Address {
        name,
        addr: addr.to_string(),
    })
}

fn unquote(s: &str) -> String {
    let mut out = String::new();
    let mut escaped = false;
    for c in s.chars() {
        if !escaped && c == '\\' {
            escaped = true;
            continue;
        }
        escaped = false;
        out.push(c);
    }
    out
}

/// `local@domain`, ASCII: a dot-atom local part and a domain of letters,
/// digits and hyphens.
fn check_addr(addr: &str) -> Result<(), String> {
    if addr.is_empty() {
        return Err("it is empty".into());
    }
    if addr.len() > MAX_ADDRESS {
        return Err(format!("longer than {MAX_ADDRESS} bytes"));
    }
    let (local, domain) = addr.split_once('@').ok_or("no '@'")?;
    let dot_atom = |s: &str, ok: &dyn Fn(char) -> bool| {
        !s.is_empty()
            && s.split('.')
                .all(|part| !part.is_empty() && part.chars().all(ok))
    };
    if !dot_atom(local, &is_atext) {
        return Err(
            "the part before '@' must be letters, digits, dots and !#$%&'*+-/=?^_`{|}~".into(),
        );
    }
    let label = |c: char| c.is_ascii_alphanumeric() || c == '-';
    if !dot_atom(domain, &label)
        || domain
            .split('.')
            .any(|l| l.starts_with('-') || l.ends_with('-'))
    {
        return Err("the domain must be letters, digits and hyphens between dots".into());
    }
    Ok(())
}

/// A subject as the draft takes it: one line, at most 998 characters.
pub fn check_subject(subject: &str) -> Result<(), String> {
    if subject.chars().any(char::is_control) {
        return Err("subject must be one line, without control characters".into());
    }
    if subject.chars().count() > 998 {
        return Err("subject is longer than 998 characters".into());
    }
    Ok(())
}

/// `text` as RFC 2047 encoded words (`=?UTF-8?B?...?=`), each within 75
/// characters and cut on character boundaries. Readers join adjacent
/// encoded words without the space between them.
pub fn encoded_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let mut end = (start + WORD_BYTES).min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        words.push(format!(
            "=?UTF-8?B?{}?=",
            STANDARD.encode(&text[start..end])
        ));
        start = end;
    }
    words
}

/// One header field, folded between tokens to stay near 78 characters a
/// line, ending in CRLF.
fn field(out: &mut String, name: &str, tokens: &[String]) {
    let mut line = name.len() + 1;
    out.push_str(name);
    out.push(':');
    for (i, t) in tokens.iter().enumerate() {
        // A folded line must hold more than whitespace, so an empty token
        // (two spaces in a row) is never put at the start of one.
        if i > 0 && !t.is_empty() && line + 1 + t.len() > FOLD_AT {
            out.push_str("\r\n");
            line = 0;
        }
        out.push(' ');
        out.push_str(t);
        line += 1 + t.len();
    }
    out.push_str("\r\n");
}

fn address_tokens(list: &[Address]) -> Vec<String> {
    let mut tokens = Vec::new();
    for (i, a) in list.iter().enumerate() {
        let mut t = a.tokens();
        if i + 1 < list.len() {
            t.last_mut().expect("an address has a token").push(',');
        }
        tokens.extend(t);
    }
    tokens
}

fn subject_tokens(subject: &str) -> Vec<String> {
    let plain = subject.chars().all(|c| (' '..='~').contains(&c))
        && !subject.contains("=?")
        && subject.split(' ').all(|w| w.len() <= 900);
    if plain {
        subject.split(' ').map(str::to_string).collect()
    } else {
        encoded_words(subject)
    }
}

/// An RFC 5322 date for `secs` since the epoch, in UTC.
pub fn date(secs: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = secs.div_euclid(86_400);
    let rest = secs.rem_euclid(86_400);
    // Howard Hinnant's days-to-civil.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{}, {day} {} {year} {:02}:{:02}:{:02} +0000",
        DAYS[days.rem_euclid(7) as usize],
        MONTHS[(month - 1) as usize],
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// A Message-ID (without angle brackets) on `domain`: derived from `key`
/// when there is one, so saving under the same key twice names the same
/// message, else unique to this call.
pub fn message_id(key: Option<&str>, domain: &str) -> String {
    let mut h = Sha256::new();
    match key {
        Some(k) => {
            h.update(b"mail-review draft key\0");
            h.update(k.as_bytes());
        }
        None => {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            h.update(b"mail-review draft\0");
            h.update(now.to_be_bytes());
            h.update(std::process::id().to_be_bytes());
            h.update(NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        }
    }
    let digest = h.finalize();
    format!("mr.{}@{domain}", hex::encode(&digest[..16]))
}

/// A Message-ID as found in a header, fit to be written into one: ASCII,
/// no space, no angle bracket.
pub fn writable_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_graphic() && !matches!(c, '<' | '>' | '"' | '\\'))
}

/// `body` with every line ending as CRLF, ending in one.
pub fn crlf(body: &str) -> String {
    let unix = body.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = unix.replace('\n', "\r\n");
    if !out.is_empty() && !out.ends_with("\r\n") {
        out.push_str("\r\n");
    }
    out
}

/// Quoted-printable (RFC 2045) of a CRLF body: lines of at most 76
/// characters, soft breaks marked `=`, trailing whitespace encoded.
pub fn quoted_printable(body: &str) -> String {
    let mut out = String::new();
    let lines: Vec<&str> = body.split("\r\n").collect();
    // A body ending in CRLF splits into a last, empty piece.
    let count = if body.ends_with("\r\n") {
        lines.len() - 1
    } else {
        lines.len()
    };
    for line in &lines[..count] {
        let bytes = line.as_bytes();
        let mut width = 0;
        for (i, &b) in bytes.iter().enumerate() {
            let last = i + 1 == bytes.len();
            let literal = matches!(b, 33..=60 | 62..=126) || (matches!(b, b' ' | b'\t') && !last);
            let token = if literal {
                (b as char).to_string()
            } else {
                format!("={b:02X}")
            };
            // 75 leaves room for the `=` of a soft break.
            if width + token.len() > 75 {
                out.push_str("=\r\n");
                width = 0;
            }
            out.push_str(&token);
            width += token.len();
        }
        out.push_str("\r\n");
    }
    out
}

/// What a draft is built from.
#[derive(Debug, Clone)]
pub struct Compose<'a> {
    pub from: Option<&'a Address>,
    pub to: &'a [Address],
    pub cc: &'a [Address],
    pub subject: &'a str,
    pub body: &'a str,
    /// Without angle brackets.
    pub message_id: &'a str,
    /// The Message-ID of the message answered, without angle brackets.
    pub in_reply_to: Option<&'a str>,
    /// That message's own References, oldest first, without angle brackets.
    pub parent_references: &'a [String],
    /// Seconds since the epoch.
    pub date: i64,
}

impl Compose<'_> {
    /// The draft's References: the answered message's, then its own id,
    /// trimmed to the root and the newest when long.
    pub fn references(&self) -> Vec<String> {
        let Some(parent) = self.in_reply_to.filter(|p| writable_id(p)) else {
            return Vec::new();
        };
        let mut refs: Vec<String> = Vec::new();
        for r in self
            .parent_references
            .iter()
            .map(String::as_str)
            .chain([parent])
        {
            if writable_id(r) && !refs.iter().any(|x| x == r) {
                refs.push(r.to_string());
            }
        }
        if refs.len() > MAX_REFERENCES {
            let keep = refs.len() - (MAX_REFERENCES - 1);
            refs.drain(1..keep);
        }
        refs
    }

    /// The message, ready to append.
    pub fn build(&self) -> Vec<u8> {
        let mut h = String::new();
        field(&mut h, "Date", &[date(self.date)]);
        if let Some(from) = self.from {
            field(&mut h, "From", &from.tokens());
        }
        if !self.to.is_empty() {
            field(&mut h, "To", &address_tokens(self.to));
        }
        if !self.cc.is_empty() {
            field(&mut h, "Cc", &address_tokens(self.cc));
        }
        if self.subject.is_empty() {
            h.push_str("Subject:\r\n");
        } else {
            field(&mut h, "Subject", &subject_tokens(self.subject));
        }
        field(&mut h, "Message-ID", &[format!("<{}>", self.message_id)]);
        let refs = self.references();
        if let Some(parent) = self.in_reply_to.filter(|p| writable_id(p)) {
            field(&mut h, "In-Reply-To", &[format!("<{parent}>")]);
            let tokens: Vec<String> = refs.iter().map(|r| format!("<{r}>")).collect();
            field(&mut h, "References", &tokens);
        }
        h.push_str("MIME-Version: 1.0\r\n");
        h.push_str("Content-Type: text/plain; charset=utf-8\r\n");
        let body = crlf(self.body);
        let seven_bit = body.is_ascii()
            && !body.bytes().any(|b| b == 0)
            && body.split("\r\n").all(|l| l.len() <= 998);
        let body = if seven_bit {
            h.push_str("Content-Transfer-Encoding: 7bit\r\n");
            body
        } else {
            h.push_str("Content-Transfer-Encoding: quoted-printable\r\n");
            quoted_printable(&body)
        };
        let _ = write!(h, "\r\n{body}");
        h.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> Address {
        addresses(&[s.to_string()]).unwrap().remove(0)
    }

    /// Every line ends in CRLF and no CR or LF stands alone.
    fn assert_crlf(raw: &[u8]) {
        for (i, &b) in raw.iter().enumerate() {
            if b == b'\n' {
                assert!(i > 0 && raw[i - 1] == b'\r', "bare LF at {i}");
            }
            if b == b'\r' {
                assert_eq!(raw.get(i + 1), Some(&b'\n'), "bare CR at {i}");
            }
        }
        assert!(raw.ends_with(b"\r\n"));
    }

    fn header_lines(raw: &[u8]) -> Vec<String> {
        let text = String::from_utf8(raw.to_vec()).unwrap();
        let head = text.split("\r\n\r\n").next().unwrap().to_string();
        head.split("\r\n").map(str::to_string).collect()
    }

    #[test]
    fn addresses_are_read_checked_and_shown() {
        let list = addresses(&[
            "ada@example.com".into(),
            "Ada Lovelace <ada@example.com>".into(),
            "\"Lovelace, Ada\" <ada@example.com>, bob@example.org".into(),
            "  Élise   Dupont <elise@example.fr> ".into(),
        ])
        .unwrap();
        let shown: Vec<String> = list.iter().map(Address::shown).collect();
        assert_eq!(
            shown,
            [
                "ada@example.com",
                "Ada Lovelace <ada@example.com>",
                "\"Lovelace, Ada\" <ada@example.com>",
                "bob@example.org",
                "Élise Dupont <elise@example.fr>",
            ]
        );
        // A quoted name cut at its comma, as a comma-separated edit splits
        // it, still reads as one.
        let cut = addresses(&["\"Lovelace".into(), "Ada\" <ada@example.com>".into()]).unwrap();
        assert_eq!(cut.len(), 1);
        assert_eq!(cut[0].name.as_deref(), Some("Lovelace, Ada"));
        assert!(addresses(&[]).unwrap().is_empty());
        assert!(addresses(&["".into(), " , ".into()]).unwrap().is_empty());

        for bad in [
            "ada",
            "ada@",
            "@example.com",
            "ada@@example.com",
            "a da@example.com",
            "ada@exa_mple.com",
            "ada@-example.com",
            "ada..x@example.com",
            "Ada <ada@example.com",
            "Ada <ada@example.com> x",
            "Ada\" <ada@example.com>",
            "\"Ada <ada@example.com>",
            "Ada\r\nBcc: eve@example.com <ada@example.com>",
            "ådå@example.com",
        ] {
            assert!(addresses(&[bad.to_string()]).is_err(), "{bad}");
        }
        assert_eq!(
            addr("Bob <bob@mail.example.org>").domain(),
            "mail.example.org"
        );
    }

    #[test]
    fn non_ascii_header_text_is_encoded_and_decodes_back() {
        let words = encoded_words(&"é".repeat(40));
        assert!(words.len() > 1);
        for w in &words {
            assert!(w.len() <= 75, "{w}");
            assert!(w.starts_with("=?UTF-8?B?") && w.ends_with("?="), "{w}");
        }
        let to = [addr("Zoë Ångström <zoe@example.com>")];
        let subject = "Re: Élan, the 🦀 report";
        let raw = Compose {
            from: None,
            to: &to,
            cc: &[],
            subject,
            body: "Hi\n",
            message_id: "mr.1@example.com",
            in_reply_to: None,
            parent_references: &[],
            date: 0,
        }
        .build();
        assert!(raw.is_ascii(), "{}", String::from_utf8_lossy(&raw));
        assert_crlf(&raw);
        let (h, body, _) = crate::message::parse(&raw);
        assert_eq!(h.subject.as_deref(), Some(subject));
        assert_eq!(h.to, ["Zoë Ångström <zoe@example.com>"]);
        assert_eq!(body.text, "Hi");
        // Text that only looks like an encoded word is encoded so that it
        // reads back as written.
        let raw = Compose {
            subject: "=?UTF-8?B?eA==?=",
            ..Compose {
                from: None,
                to: &[],
                cc: &[],
                subject: "",
                body: "",
                message_id: "mr.1@example.com",
                in_reply_to: None,
                parent_references: &[],
                date: 0,
            }
        }
        .build();
        let (h, _, _) = crate::message::parse(&raw);
        assert_eq!(h.subject.as_deref(), Some("=?UTF-8?B?eA==?="));
    }

    #[test]
    fn a_reply_carries_in_reply_to_and_the_references_chain() {
        let parent_refs = vec![
            "root@example.com".to_string(),
            "mid@example.com".to_string(),
        ];
        let to = [addr("ada@example.com")];
        let c = Compose {
            from: Some(&to[0]),
            to: &to,
            cc: &[],
            subject: "Re: kickoff",
            body: "Yes.",
            message_id: "mr.2@example.com",
            in_reply_to: Some("parent@example.com"),
            parent_references: &parent_refs,
            date: 1_797_415_200,
        };
        assert_eq!(
            c.references(),
            ["root@example.com", "mid@example.com", "parent@example.com"]
        );
        let raw = c.build();
        assert_crlf(&raw);
        let lines = header_lines(&raw);
        assert!(
            lines.contains(&"In-Reply-To: <parent@example.com>".to_string()),
            "{lines:?}"
        );
        let (h, _, _) = crate::message::parse(&raw);
        assert_eq!(h.in_reply_to, ["parent@example.com"]);
        assert_eq!(
            h.references,
            ["root@example.com", "mid@example.com", "parent@example.com"]
        );
        assert_eq!(h.message_id.as_deref(), Some("mr.2@example.com"));
        assert_eq!(h.from.as_deref(), Some("ada@example.com"));
        assert_eq!(h.date.as_deref(), Some("2026-12-16T10:00:00Z"));

        // A long chain keeps its root and the newest.
        let long: Vec<String> = (0..30).map(|i| format!("r{i}@example.com")).collect();
        let refs = Compose {
            parent_references: &long,
            ..c.clone()
        }
        .references();
        assert_eq!(refs.len(), MAX_REFERENCES);
        assert_eq!(refs[0], "r0@example.com");
        assert_eq!(refs.last().unwrap(), "parent@example.com");
        assert_eq!(refs[refs.len() - 2], "r29@example.com");

        // An id that cannot be written into a header is left out, and a
        // parent without a usable one gives no threading at all.
        let odd = vec!["a b@example.com".to_string()];
        let refs = Compose {
            parent_references: &odd,
            ..c.clone()
        }
        .references();
        assert_eq!(refs, ["parent@example.com"]);
        let raw = Compose {
            in_reply_to: Some("bad id"),
            ..c
        }
        .build();
        let text = String::from_utf8(raw).unwrap();
        assert!(!text.contains("In-Reply-To") && !text.contains("References"));
    }

    #[test]
    fn long_headers_fold_and_bodies_pick_an_encoding() {
        let to: Vec<Address> = (0..12)
            .map(|i| addr(&format!("Person Number {i} <person{i}@example.com>")))
            .collect();
        let subject = "word ".repeat(40);
        let c = Compose {
            from: None,
            to: &to,
            cc: &[],
            subject: subject.trim_end(),
            body: "plain ascii\nsecond line",
            message_id: "mr.3@example.com",
            in_reply_to: None,
            parent_references: &[],
            date: 0,
        };
        let raw = c.build();
        assert_crlf(&raw);
        for line in header_lines(&raw) {
            assert!(line.len() <= FOLD_AT, "{line}");
            assert!(!line.trim().is_empty() || line.is_empty());
        }
        let text = String::from_utf8(raw.clone()).unwrap();
        assert!(text.contains("Content-Transfer-Encoding: 7bit\r\n"));
        assert!(text.ends_with("\r\n\r\nplain ascii\r\nsecond line\r\n"));
        let (h, body, _) = crate::message::parse(&raw);
        assert_eq!(h.to.len(), 12);
        assert_eq!(h.subject.as_deref(), Some(subject.trim_end()));
        assert_eq!(body.text, "plain ascii\nsecond line");

        let body = format!("Grüße,\r\ntrailing space \n{}\rend", "x".repeat(200));
        let raw = Compose {
            body: &body,
            ..c.clone()
        }
        .build();
        assert_crlf(&raw);
        let text = String::from_utf8(raw.clone()).unwrap();
        assert!(text.contains("Content-Transfer-Encoding: quoted-printable\r\n"));
        let encoded = text.split("\r\n\r\n").nth(1).unwrap();
        for line in encoded.split("\r\n") {
            assert!(line.len() <= 76, "{line}");
        }
        assert!(encoded.contains("space=20\r\n"), "{encoded}");
        let (_, parsed, _) = crate::message::parse(&raw);
        assert_eq!(
            parsed.text,
            format!("Grüße,\ntrailing space \n{}\nend", "x".repeat(200))
        );

        let raw = Compose {
            subject: "",
            body: "",
            ..c
        }
        .build();
        assert_crlf(&raw);
        assert!(String::from_utf8(raw).unwrap().contains("\r\nSubject:\r\n"));
    }

    #[test]
    fn dates_and_ids() {
        assert_eq!(date(0), "Thu, 1 Jan 1970 00:00:00 +0000");
        assert_eq!(date(1_797_415_200), "Wed, 16 Dec 2026 10:00:00 +0000");
        assert_eq!(date(951_782_400), "Tue, 29 Feb 2000 00:00:00 +0000");
        let a = message_id(Some("apv-1"), "example.com");
        assert_eq!(a, message_id(Some("apv-1"), "example.com"));
        assert_ne!(a, message_id(Some("apv-2"), "example.com"));
        assert!(a.starts_with("mr.") && a.ends_with("@example.com"), "{a}");
        assert_ne!(
            message_id(None, NEUTRAL_DOMAIN),
            message_id(None, NEUTRAL_DOMAIN)
        );
        assert!(check_subject("one line").is_ok());
        assert!(check_subject("two\nlines").is_err());
        assert!(check_subject(&"x".repeat(999)).is_err());
    }
}
