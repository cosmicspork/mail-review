//! The opaque strings the IMAP adapter hands out. A message id holds the
//! folder, its UIDVALIDITY and the message's UID; a search cursor holds the
//! folder, its UIDVALIDITY, the UID to read on below, and a digest of the
//! search it continues. Both are base64url (no padding) of a version byte and
//! those fields, so they survive any JSON or shell, and a changed layout gets
//! a new version byte rather than a misread.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::adapter::{foreign_id, id_kind};

const MESSAGE_V1: u8 = id_kind::IMAP_MESSAGE;
const CURSOR_V1: u8 = id_kind::IMAP_CURSOR;

/// Where a message was: enough to fetch it again, and to tell when it is no
/// longer there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageId {
    /// The folder's name as the server spells it on the wire.
    pub folder: String,
    pub uidvalidity: u32,
    pub uid: u32,
}

impl MessageId {
    pub fn mint(&self) -> String {
        let mut b = vec![MESSAGE_V1];
        b.extend_from_slice(&self.uidvalidity.to_be_bytes());
        b.extend_from_slice(&self.uid.to_be_bytes());
        b.extend_from_slice(self.folder.as_bytes());
        URL_SAFE_NO_PAD.encode(b)
    }

    pub fn parse(id: &str) -> Result<Self, String> {
        if let Some(what) = foreign_id(id, &[MESSAGE_V1, CURSOR_V1]) {
            return Err(format!(
                "{id:?} is {what}, not a message id this IMAP account gave out"
            ));
        }
        let bad = || format!("{id:?} is not a message id this account gave out");
        let b = URL_SAFE_NO_PAD.decode(id.trim()).map_err(|_| bad())?;
        if b.len() < 10 || b[0] != MESSAGE_V1 {
            return Err(bad());
        }
        let uidvalidity = u32::from_be_bytes(b[1..5].try_into().expect("four bytes"));
        let uid = u32::from_be_bytes(b[5..9].try_into().expect("four bytes"));
        let folder = String::from_utf8(b[9..].to_vec()).map_err(|_| bad())?;
        if uid == 0 {
            return Err(bad());
        }
        Ok(Self {
            folder,
            uidvalidity,
            uid,
        })
    }
}

/// Where the next page of a search starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    pub folder: String,
    pub uidvalidity: u32,
    /// The next page holds UIDs below this one.
    pub below: u32,
    /// A digest of the search criteria, so a cursor is not used to continue
    /// a different search.
    pub search: [u8; 8],
}

impl Cursor {
    pub fn mint(&self) -> String {
        let mut b = vec![CURSOR_V1];
        b.extend_from_slice(&self.uidvalidity.to_be_bytes());
        b.extend_from_slice(&self.below.to_be_bytes());
        b.extend_from_slice(&self.search);
        b.extend_from_slice(self.folder.as_bytes());
        URL_SAFE_NO_PAD.encode(b)
    }

    pub fn parse(cursor: &str) -> Result<Self, String> {
        if let Some(what) = foreign_id(cursor, &[MESSAGE_V1, CURSOR_V1]) {
            return Err(format!(
                "{cursor:?} is {what}, not a cursor a search of this IMAP account gave out"
            ));
        }
        let bad = || format!("{cursor:?} is not a cursor a search gave out");
        let b = URL_SAFE_NO_PAD.decode(cursor.trim()).map_err(|_| bad())?;
        if b.len() < 18 || b[0] != CURSOR_V1 {
            return Err(bad());
        }
        Ok(Self {
            uidvalidity: u32::from_be_bytes(b[1..5].try_into().expect("four bytes")),
            below: u32::from_be_bytes(b[5..9].try_into().expect("four bytes")),
            search: b[9..17].try_into().expect("eight bytes"),
            folder: String::from_utf8(b[17..].to_vec()).map_err(|_| bad())?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_ids_round_trip_and_stay_url_safe() {
        for folder in ["INBOX", "Archive/2026", "Entw&APw-rfe", "a b+c/d?"] {
            let id = MessageId {
                folder: folder.into(),
                uidvalidity: u32::MAX,
                uid: 42,
            };
            let minted = id.mint();
            assert!(
                minted
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "{minted}"
            );
            assert_eq!(MessageId::parse(&minted).unwrap(), id);
        }
    }

    #[test]
    fn what_is_not_a_message_id_is_refused() {
        let cursor = Cursor {
            folder: "INBOX".into(),
            uidvalidity: 1,
            below: 9,
            search: [7; 8],
        }
        .mint();
        let zero_uid = URL_SAFE_NO_PAD.encode([1, 0, 0, 0, 1, 0, 0, 0, 0, b'I']);
        let no_folder = URL_SAFE_NO_PAD.encode([1, 0, 0, 0, 1, 0, 0, 0, 5]);
        let not_utf8 = URL_SAFE_NO_PAD.encode([1, 0, 0, 0, 1, 0, 0, 0, 5, 0xff]);
        for bad in ["", "m-1", "!!!", &cursor, &zero_uid, &no_folder, &not_utf8] {
            assert!(MessageId::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn cursors_round_trip_and_are_not_message_ids() {
        let c = Cursor {
            folder: "INBOX".into(),
            uidvalidity: 7,
            below: 100,
            search: [1, 2, 3, 4, 5, 6, 7, 8],
        };
        assert_eq!(Cursor::parse(&c.mint()).unwrap(), c);
        let id = MessageId {
            folder: "INBOX".into(),
            uidvalidity: 7,
            uid: 100,
        }
        .mint();
        assert!(Cursor::parse(&id).is_err());
        assert!(Cursor::parse("nope").is_err());
    }
}
