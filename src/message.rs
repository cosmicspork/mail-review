//! A message's raw bytes (RFC 5322 and MIME) turned into what the tools
//! answer with: decoded header fields, the body as text, and the attachment
//! list. Any adapter that can fetch a raw message uses this.

use mail_parser::{AddressList, MessageParser, PartKind, TextList};
use sha2::{Digest, Sha256};

use crate::adapter::{Attachment, BODY_CAP, Body};

/// The most HTML converted to text. A body bigger than this is cut before
/// conversion, as its text would be cut at [`BODY_CAP`] anyway.
const HTML_INPUT_CAP: usize = 1024 * 1024;
/// The column html2text wraps at.
const HTML_WIDTH: usize = 100;

/// The header fields the tools show, RFC 2047 encoded words decoded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers {
    /// RFC 3339, from the Date field.
    pub date: Option<String>,
    pub from: Option<String>,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub subject: Option<String>,
    /// Without angle brackets.
    pub message_id: Option<String>,
    pub in_reply_to: Vec<String>,
    pub references: Vec<String>,
}

impl Headers {
    /// The conversation's root: the first reference, else what this answers,
    /// else this message itself.
    pub fn root(&self) -> Option<&str> {
        self.references
            .first()
            .or(self.in_reply_to.first())
            .or(self.message_id.as_ref())
            .map(String::as_str)
    }

    /// Every Message-ID this message names: its own, what it answers and
    /// what it refers to.
    pub fn ids(&self) -> Vec<&str> {
        let mut ids: Vec<&str> = Vec::new();
        for id in self
            .message_id
            .iter()
            .chain(&self.in_reply_to)
            .chain(&self.references)
        {
            if !ids.contains(&id.as_str()) {
                ids.push(id);
            }
        }
        ids
    }
}

/// An opaque thread id: the same for every message whose root is the same.
/// `fallback` stands in for a message with no Message-ID at all.
pub fn thread_id(headers: &Headers, fallback: &str) -> String {
    let root = headers.root().unwrap_or(fallback);
    let digest = Sha256::digest(root.as_bytes());
    format!("t{}", hex::encode(&digest[..8]))
}

fn address_strings(list: Option<AddressList<'_>>) -> Vec<String> {
    let Some(list) = list else { return Vec::new() };
    list.mailboxes()
        .filter_map(|m| match (m.name(), m.address()) {
            (Some(n), Some(a)) if !n.is_empty() => Some(format!("{n} <{a}>")),
            (_, Some(a)) => Some(a.to_string()),
            (Some(n), None) => Some(n.to_string()),
            (None, None) => None,
        })
        .collect()
}

fn text_list(list: Option<TextList<'_>>) -> Vec<String> {
    let Some(list) = list else { return Vec::new() };
    (0..list.len())
        .filter_map(|i| list.get(i))
        .map(str::to_string)
        .collect()
}

fn headers_of(m: &mail_parser::Message<'_>) -> Headers {
    Headers {
        date: m.date().map(|d| d.to_rfc3339()),
        from: address_strings(m.from()).into_iter().next(),
        to: address_strings(m.to()),
        cc: address_strings(m.cc()),
        subject: m.subject().map(str::to_string),
        message_id: m.message_id().map(str::to_string),
        in_reply_to: text_list(m.in_reply_to()),
        references: text_list(m.references()),
    }
}

/// The header fields of a header block (or of a whole message).
pub fn headers(raw: &[u8]) -> Headers {
    MessageParser::new()
        .parse_headers(raw)
        .map(|m| headers_of(&m))
        .unwrap_or_default()
}

/// A whole message: its header fields, its body as text and its
/// attachments.
pub fn parse(raw: &[u8]) -> (Headers, Body, Vec<Attachment>) {
    let Some(m) = MessageParser::new().parse(raw) else {
        return (Headers::default(), no_body(), Vec::new());
    };
    let root = m.root();
    let plain: Vec<String> = root
        .text_body()
        .filter(|p| matches!(p.kind(), PartKind::Text))
        .filter_map(|p| p.text().map(|t| t.into_owned()))
        .collect();
    let body = if !plain.is_empty() {
        text_body(&plain.join("\n"), "text")
    } else {
        let html: Vec<String> = root
            .html_body()
            .filter(|p| matches!(p.kind(), PartKind::Html))
            .filter_map(|p| p.text().map(|t| t.into_owned()))
            .collect();
        if html.is_empty() {
            no_body()
        } else {
            text_body(&html_to_text(&html.join("\n")), "html")
        }
    };
    // Attachments as RFC 8621 counts them, plus media shown inline in the
    // text body (a message that is only an image, say): neither is read
    // as text, so both are listed.
    let mut parts: Vec<_> = root.attachments().collect();
    for p in root.text_body() {
        if !matches!(p.kind(), PartKind::Text | PartKind::Html)
            && !parts.iter().any(|a| a.id() == p.id())
        {
            parts.push(p);
        }
    }
    let attachments = parts
        .into_iter()
        .map(|p| Attachment {
            name: p.attachment_name().map(str::to_string),
            mime_type: p
                .content_type()
                .map(|c| match c.subtype() {
                    Some(s) => format!("{}/{}", c.ctype(), s),
                    None => c.ctype().to_string(),
                })
                .unwrap_or_else(|| "application/octet-stream".into())
                .to_ascii_lowercase(),
            size: p.decoded_len(),
        })
        .collect();
    (headers_of(&m), body, attachments)
}

pub(crate) fn no_body() -> Body {
    Body {
        text: String::new(),
        source: "none",
        truncated: false,
    }
}

/// `text` as a body: line endings made LF, trailing space dropped, and cut
/// at [`BODY_CAP`].
pub(crate) fn text_body(text: &str, source: &'static str) -> Body {
    let normal = text.replace("\r\n", "\n");
    let (text, truncated) = cap(normal.trim_end(), BODY_CAP);
    Body {
        text,
        source,
        truncated,
    }
}

/// HTML as plain text, link targets kept as numbered footnotes. Tables are
/// read a cell at a time with no borders: most mail uses them for layout,
/// and drawn as tables they come out as rules and padding around the text.
pub fn html_to_text(html: &str) -> String {
    let html = &html[..floor_char_boundary(html, HTML_INPUT_CAP)];
    let text = html2text::config::plain()
        .raw_mode(true)
        .string_from_read(html.as_bytes(), HTML_WIDTH)
        // html2text fails only on a reader's error, which a byte slice never
        // gives; fall back to the simpler converter rather than lose the body.
        .unwrap_or_else(|_| mail_parser::html_to_text(html));
    tidy(&text)
}

/// `text` with trailing whitespace cut from every line, each run of blank
/// lines made one, and no blank lines at either end. Spacer cells come out
/// of html2text as lines of non-breaking spaces, which this also removes.
fn tidy(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut blank_run = false;
    for line in text.lines().map(str::trim_end) {
        if line.is_empty() {
            blank_run = !out.is_empty();
            continue;
        }
        if blank_run {
            out.push('\n');
            blank_run = false;
        }
        out.push_str(line);
        out.push('\n');
    }
    out.truncate(out.trim_end().len());
    out
}

fn floor_char_boundary(s: &str, at: usize) -> usize {
    if at >= s.len() {
        return s.len();
    }
    let mut i = at;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// `text` cut to at most `limit` bytes on a character boundary, with a
/// marker saying where and how much was left out; and whether it was cut.
pub fn cap(text: &str, limit: usize) -> (String, bool) {
    if text.len() <= limit {
        return (text.to_string(), false);
    }
    let at = floor_char_boundary(text, limit);
    let mut out = text[..at].to_string();
    out.push_str(&format!(
        "\n\n[mail-review: body cut here, after {at} of its {} bytes of text]",
        text.len()
    ));
    (out, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIXED: &str = "From: =?UTF-8?Q?Ad=C3=A1?= <ada@example.com>\r\n\
To: Bob <bob@example.com>, carol@example.com\r\n\
Cc: Dan <dan@example.com>\r\n\
Subject: =?UTF-8?B?w4lsYW4=?= report\r\n\
Date: Tue, 1 Dec 2026 10:00:00 +0000\r\n\
Message-ID: <c@example.com>\r\n\
In-Reply-To: <b@example.com>\r\n\
References: <a@example.com> <b@example.com>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=XX\r\n\
\r\n\
--XX\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Hello there.\r\n\
--XX\r\n\
Content-Type: application/pdf; name=report.pdf\r\n\
Content-Disposition: attachment; filename=report.pdf\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
JVBERi0xLjQK\r\n\
--XX--\r\n";

    #[test]
    fn headers_body_and_attachments_are_decoded() {
        let (h, body, attachments) = parse(MIXED.as_bytes());
        assert_eq!(h.from.as_deref(), Some("Adá <ada@example.com>"));
        assert_eq!(h.to, ["Bob <bob@example.com>", "carol@example.com"]);
        assert_eq!(h.cc, ["Dan <dan@example.com>"]);
        assert_eq!(h.subject.as_deref(), Some("Élan report"));
        assert_eq!(h.date.as_deref(), Some("2026-12-01T10:00:00Z"));
        assert_eq!(h.message_id.as_deref(), Some("c@example.com"));
        assert_eq!(h.in_reply_to, ["b@example.com"]);
        assert_eq!(h.references, ["a@example.com", "b@example.com"]);
        assert_eq!(h.root(), Some("a@example.com"));
        assert_eq!(h.ids(), ["c@example.com", "b@example.com", "a@example.com"]);
        assert_eq!(body.text, "Hello there.");
        assert_eq!(body.source, "text");
        assert!(!body.truncated);
        assert_eq!(
            attachments,
            [Attachment {
                name: Some("report.pdf".into()),
                mime_type: "application/pdf".into(),
                size: 9,
            }]
        );
        assert_eq!(headers(MIXED.as_bytes()), h);
    }

    #[test]
    fn a_thread_shares_one_id() {
        let first = Headers {
            message_id: Some("a@example.com".into()),
            ..Headers::default()
        };
        let reply = Headers {
            message_id: Some("b@example.com".into()),
            in_reply_to: vec!["a@example.com".into()],
            references: vec!["a@example.com".into()],
            ..Headers::default()
        };
        assert_eq!(thread_id(&first, "x"), thread_id(&reply, "y"));
        assert_ne!(
            thread_id(&Headers::default(), "x"),
            thread_id(&Headers::default(), "y")
        );
        assert!(thread_id(&first, "x").starts_with('t'));
    }

    #[test]
    fn html_only_mail_is_read_as_text() {
        let raw = "Subject: hi\r\nContent-Type: text/html; charset=utf-8\r\n\r\n\
<html><head><style>p{color:red}</style><script>alert(1)</script></head>\
<body><h1>Welcome</h1><p>Read the <a href=\"https://example.com/x\">terms</a>.</p>\
<ul><li>one</li><li>two</li></ul></body></html>\r\n";
        let (_, body, attachments) = parse(raw.as_bytes());
        assert_eq!(body.source, "html");
        assert!(attachments.is_empty());
        for want in ["Welcome", "terms", "https://example.com/x", "one", "two"] {
            assert!(body.text.contains(want), "{want}: {}", body.text);
        }
        for unwanted in ["<p>", "color:red", "alert(1)"] {
            assert!(!body.text.contains(unwanted), "{unwanted}: {}", body.text);
        }
    }

    fn html_mail(html: &str) -> String {
        format!("Subject: x\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{html}\r\n")
    }

    #[test]
    fn layout_tables_read_as_their_text() {
        let raw = html_mail(include_str!("testdata/layout-notification.html"));
        let (_, body, _) = parse(raw.as_bytes());
        assert_eq!(body.source, "html");
        let lines: Vec<&str> = body.text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            assert!(
                !line.chars().any(|c| ('\u{2500}'..='\u{257f}').contains(&c)),
                "box drawing on line {i}: {line:?}"
            );
            assert_eq!(line.trim_end(), *line, "trailing space on line {i}");
            if i > 0 {
                assert!(
                    !(line.is_empty() && lines[i - 1].is_empty()),
                    "two blank lines at {i}"
                );
            }
        }
        assert!(!lines.first().unwrap().is_empty());
        assert!(!lines.last().unwrap().is_empty());
        let mut from = 0;
        for want in [
            "Hey alex-example!",
            "named **deploy-scripts** with the `repo` and `workflow` scopes was",
            "If you did not add this token, remove it at once and change your password.",
            "[Review your tokens][2]",
            "visit [your security log][3].",
            "because of a security event on your Example Code account.",
            "[1]: https://example.com/",
            "[2]: https://example.com/settings/tokens",
            "[3]: https://example.com/settings/security-log",
        ] {
            let at = body.text[from..]
                .find(want)
                .unwrap_or_else(|| panic!("{want:?} missing or out of order:\n{}", body.text));
            from += at + want.len();
        }
    }

    #[test]
    fn data_tables_keep_each_cell_together_and_rows_in_order() {
        let html = "<table>\
<tr><th>Name</th><th>Role</th><th>Started</th></tr>\
<tr><td>Ada Example</td><td>Engineer on the platform team</td><td>5 January 2026</td></tr>\
<tr><td>Bo Sample</td><td>Designer</td><td>17 March 2026</td></tr>\
</table>";
        let text = html_to_text(html);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines,
            [
                "Name",
                "Role",
                "Started",
                "Ada Example",
                "Engineer on the platform team",
                "5 January 2026",
                "Bo Sample",
                "Designer",
                "17 March 2026",
            ],
            "{text}"
        );
    }

    #[test]
    fn layout_padding_does_not_count_toward_the_cap() {
        // Each spacer row came out as a line of padding the width of the
        // table: enough of them once pushed a short mail over the cap.
        let spacer = "<tr><td>&nbsp;</td></tr>".repeat(BODY_CAP / 200);
        let sentence =
            "This sentence is long enough to set the width of the one column in the table.";
        let html = format!("<table>{spacer}<tr><td>{sentence}</td></tr>{spacer}</table>");
        let (_, body, _) = parse(html_mail(&html).as_bytes());
        assert!(!body.truncated);
        assert_eq!(body.text, sentence);
    }

    #[test]
    fn tidy_trims_lines_and_collapses_blank_runs() {
        let messy = "\n \u{a0}\nfirst  \n\u{a0}\n\n \nsecond\t\nthird\n\n\n";
        assert_eq!(tidy(messy), "first\n\nsecond\nthird");
        assert_eq!(tidy(" \n\u{a0}\n"), "");
    }

    #[test]
    fn a_message_without_a_text_part_has_no_body() {
        let raw = "Subject: x\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0K\r\n";
        let (_, body, attachments) = parse(raw.as_bytes());
        assert_eq!(body.source, "none");
        assert_eq!(body.text, "");
        assert_eq!(attachments.len(), 1);
        assert_eq!(attachments[0].mime_type, "image/png");
    }

    #[test]
    fn bodies_are_capped_on_a_character_boundary() {
        assert_eq!(cap("short", 10), ("short".to_string(), false));
        // 'é' is two bytes: a cut at 3 would split the second one.
        let (out, cut) = cap("éééé", 3);
        assert!(cut);
        assert!(out.starts_with("é\n\n[mail-review: body cut here, after 2 of its 8 bytes"));
        let long = "a".repeat(BODY_CAP + 10);
        let raw = format!("Subject: big\r\nContent-Type: text/plain\r\n\r\n{long}\r\n");
        let (_, body, _) = parse(raw.as_bytes());
        assert!(body.truncated);
        assert!(body.text.len() < BODY_CAP + 100);
        assert!(
            body.text
                .ends_with(&format!("of its {} bytes of text]", BODY_CAP + 10))
        );
    }
}
