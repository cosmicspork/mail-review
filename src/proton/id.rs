//! The opaque strings the proton-local-api adapter hands out, in the IMAP
//! adapter's style: base64url (no padding) of a version byte and the fields.
//! A message id holds the service's message id and the conversation it is
//! in; a search cursor holds the position the next page starts at and a
//! digest of the search it continues. The version bytes differ from IMAP's,
//! so an id from one kind of account given to the other is refused by name.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::adapter::{foreign_id, id_kind};

const MESSAGE_V1: u8 = id_kind::PROTON_MESSAGE;
const CURSOR_V1: u8 = id_kind::PROTON_CURSOR;
/// The longest service id taken; Proton's are under 100 characters.
const MAX_ID: usize = 512;

/// A message, by the service's ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageId {
    pub id: String,
    /// Its conversation, when the service said; empty otherwise.
    pub conversation: String,
}

fn fits(id: &str) -> bool {
    id.len() <= MAX_ID && id.bytes().all(|b| b.is_ascii_graphic())
}

impl MessageId {
    pub fn mint(&self) -> String {
        let mut b = vec![MESSAGE_V1];
        b.extend_from_slice(&(self.id.len() as u16).to_be_bytes());
        b.extend_from_slice(self.id.as_bytes());
        b.extend_from_slice(self.conversation.as_bytes());
        URL_SAFE_NO_PAD.encode(b)
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        if let Some(what) = foreign_id(raw, &[MESSAGE_V1, CURSOR_V1]) {
            return Err(format!(
                "{raw:?} is {what}, not a message id this proton-local-api account gave out"
            ));
        }
        let bad = || format!("{raw:?} is not a message id this account gave out");
        let b = URL_SAFE_NO_PAD.decode(raw.trim()).map_err(|_| bad())?;
        if b.len() < 4 || b[0] != MESSAGE_V1 {
            return Err(bad());
        }
        let len = u16::from_be_bytes([b[1], b[2]]) as usize;
        let rest = &b[3..];
        if len == 0 || len > rest.len() {
            return Err(bad());
        }
        let id = String::from_utf8(rest[..len].to_vec()).map_err(|_| bad())?;
        let conversation = String::from_utf8(rest[len..].to_vec()).map_err(|_| bad())?;
        if !fits(&id) || !fits(&conversation) {
            return Err(bad());
        }
        Ok(Self { id, conversation })
    }
}

/// Where the next page of a search starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    /// How many rows earlier pages held.
    pub offset: u32,
    /// A digest of the search, so a cursor is not used to continue another.
    pub search: [u8; 8],
}

impl Cursor {
    pub fn mint(&self) -> String {
        let mut b = vec![CURSOR_V1];
        b.extend_from_slice(&self.offset.to_be_bytes());
        b.extend_from_slice(&self.search);
        URL_SAFE_NO_PAD.encode(b)
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        if let Some(what) = foreign_id(raw, &[MESSAGE_V1, CURSOR_V1]) {
            return Err(format!(
                "{raw:?} is {what}, not a cursor a search of this proton-local-api account gave \
                 out"
            ));
        }
        let bad = || format!("{raw:?} is not a cursor a search gave out");
        let b = URL_SAFE_NO_PAD.decode(raw.trim()).map_err(|_| bad())?;
        if b.len() != 13 || b[0] != CURSOR_V1 {
            return Err(bad());
        }
        Ok(Self {
            offset: u32::from_be_bytes(b[1..5].try_into().expect("four bytes")),
            search: b[5..13].try_into().expect("eight bytes"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::imap::id as imap;

    #[test]
    fn message_ids_round_trip_and_stay_url_safe() {
        for (id, conversation) in [
            ("a1B2-c3_d4==", "conv/1+2=="),
            ("x", ""),
            (&*"Z".repeat(MAX_ID), "c"),
        ] {
            let m = MessageId {
                id: id.into(),
                conversation: conversation.into(),
            };
            let minted = m.mint();
            assert!(
                minted
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "{minted}"
            );
            assert_eq!(MessageId::parse(&minted).unwrap(), m);
        }
    }

    #[test]
    fn what_is_not_a_message_id_is_refused() {
        let cursor = Cursor {
            offset: 20,
            search: [1; 8],
        }
        .mint();
        let empty = URL_SAFE_NO_PAD.encode([MESSAGE_V1, 0, 0, b'c']);
        let long = URL_SAFE_NO_PAD.encode([MESSAGE_V1, 0, 9, b'a']);
        let spaced = URL_SAFE_NO_PAD.encode([MESSAGE_V1, 0, 2, b'a', b' ']);
        for bad in ["", "m-1", "!!!", &cursor, &empty, &long, &spaced] {
            assert!(MessageId::parse(bad).is_err(), "{bad}");
        }
        assert!(
            Cursor::parse(
                &MessageId {
                    id: "a".into(),
                    conversation: String::new()
                }
                .mint()
            )
            .is_err()
        );
    }

    #[test]
    fn ids_of_the_other_adapter_are_refused_by_name() {
        let from_imap = imap::MessageId {
            folder: "INBOX".into(),
            uidvalidity: 1,
            uid: 2,
        }
        .mint();
        let e = MessageId::parse(&from_imap).unwrap_err();
        assert!(e.contains("from an IMAP account"), "{e}");
        let imap_cursor = imap::Cursor {
            folder: "INBOX".into(),
            uidvalidity: 1,
            below: 9,
            search: [0; 8],
        }
        .mint();
        let e = Cursor::parse(&imap_cursor).unwrap_err();
        assert!(e.contains("search cursor from an IMAP account"), "{e}");

        let from_proton = MessageId {
            id: "abc".into(),
            conversation: "c".into(),
        }
        .mint();
        let e = imap::MessageId::parse(&from_proton).unwrap_err();
        assert!(e.contains("from a proton-local-api account"), "{e}");
        let e = imap::Cursor::parse(
            &Cursor {
                offset: 0,
                search: [0; 8],
            }
            .mint(),
        )
        .unwrap_err();
        assert!(e.contains("from a proton-local-api account"), "{e}");
    }
}
