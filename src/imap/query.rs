//! A search as IMAP `UID SEARCH` criteria.

use sha2::{Digest, Sha256};

use crate::adapter::{Date, Search};

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// IMAP's date form, e.g. `1-Dec-2026`.
pub fn imap_date(d: Date) -> String {
    format!("{}-{}-{}", d.day, MONTHS[d.month as usize - 1], d.year)
}

/// One string argument. ASCII goes quoted. Anything else goes as a
/// non-synchronizing literal when the server takes them (LITERAL+ or
/// LITERAL-), else quoted as UTF-8, which most servers accept with
/// `CHARSET UTF-8` though RFC 3501 does not promise it.
fn string(value: &str, literal_plus: bool) -> Result<String, String> {
    if value.contains(['\r', '\n', '\0']) {
        return Err("search text cannot hold line breaks or NUL".into());
    }
    if !value.is_ascii() && literal_plus {
        return Ok(format!("{{{}+}}\r\n{value}", value.len()));
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Ok(out)
}

/// The criteria for `query`, after `UID SEARCH`.
pub fn criteria(query: &Search, literal_plus: bool) -> Result<String, String> {
    let mut keys: Vec<String> = Vec::new();
    let texts = [
        ("FROM", &query.from),
        ("TO", &query.to),
        ("SUBJECT", &query.subject),
        ("TEXT", &query.text),
    ];
    let mut utf8 = false;
    for (key, value) in texts {
        if let Some(v) = value {
            utf8 |= !v.is_ascii();
            keys.push(format!("{key} {}", string(v, literal_plus)?));
        }
    }
    if let Some(d) = query.since {
        keys.push(format!("SINCE {}", imap_date(d)));
    }
    if let Some(d) = query.before {
        keys.push(format!("BEFORE {}", imap_date(d)));
    }
    if query.unread {
        keys.push("UNSEEN".into());
    }
    if keys.is_empty() {
        keys.push("ALL".into());
    }
    let keys = keys.join(" ");
    Ok(if utf8 {
        format!("CHARSET UTF-8 {keys}")
    } else {
        keys
    })
}

/// A digest of what a search asks, the folder included, but not where its
/// page starts or how long it is.
pub fn digest(query: &Search, folder: &str) -> [u8; 8] {
    let shown = format!(
        "{folder:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{}",
        query.from, query.to, query.subject, query.text, query.since, query.before, query.unread
    );
    Sha256::digest(shown.as_bytes())[..8]
        .try_into()
        .expect("eight bytes")
}

/// A UID set for FETCH: `5,7,9`.
pub fn uid_set(uids: &[u32]) -> String {
    uids.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(s: &str) -> Option<Date> {
        Some(Date::parse(s).unwrap())
    }

    #[test]
    fn an_empty_search_is_all() {
        assert_eq!(criteria(&Search::default(), true).unwrap(), "ALL");
    }

    #[test]
    fn every_condition_becomes_a_key() {
        let q = Search {
            from: Some("ada@example.com".into()),
            to: Some("bob".into()),
            subject: Some("say \"hi\" \\ bye".into()),
            text: Some("invoice".into()),
            since: date("2026-12-01"),
            before: date("2027-01-15"),
            unread: true,
            ..Search::default()
        };
        assert_eq!(
            criteria(&q, false).unwrap(),
            "FROM \"ada@example.com\" TO \"bob\" SUBJECT \"say \\\"hi\\\" \\\\ bye\" \
             TEXT \"invoice\" SINCE 1-Dec-2026 BEFORE 15-Jan-2027 UNSEEN"
        );
    }

    #[test]
    fn non_ascii_text_names_its_charset() {
        let q = Search {
            subject: Some("Élan".into()),
            ..Search::default()
        };
        assert_eq!(
            criteria(&q, true).unwrap(),
            "CHARSET UTF-8 SUBJECT {5+}\r\nÉlan"
        );
        assert_eq!(
            criteria(&q, false).unwrap(),
            "CHARSET UTF-8 SUBJECT \"Élan\""
        );
    }

    #[test]
    fn line_breaks_cannot_inject_a_command() {
        let q = Search {
            text: Some("x\r\nA1 DELETE INBOX".into()),
            ..Search::default()
        };
        assert!(criteria(&q, true).is_err());
        assert!(criteria(&q, false).is_err());
    }

    #[test]
    fn the_digest_ignores_paging_but_not_the_search() {
        let a = Search {
            subject: Some("x".into()),
            limit: 5,
            ..Search::default()
        };
        let b = Search {
            limit: 50,
            cursor: Some("c".into()),
            ..a.clone()
        };
        assert_eq!(digest(&a, "INBOX"), digest(&b, "INBOX"));
        assert_ne!(digest(&a, "INBOX"), digest(&a, "Archive"));
        let c = Search {
            unread: true,
            ..a.clone()
        };
        assert_ne!(digest(&a, "INBOX"), digest(&c, "INBOX"));
    }

    #[test]
    fn uid_sets_are_comma_lists() {
        assert_eq!(uid_set(&[9, 7, 5]), "9,7,5");
    }
}
