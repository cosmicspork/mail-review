//! The proton-local-api adapter against a fake service on a local port:
//! what it asks the service, and what it answers with.

#[path = "proton/fake.rs"]
mod fake;

use std::collections::HashMap;

use mail_review::adapter::{Adapter, Draft, Error, Login, Search};
use mail_review::config::Account;
use mail_review::imap::id as imap_id;
use mail_review::proton::ProtonLocalApi;
use mail_review::tools::{self, Token};
use serde_json::{Value, json};

use fake::{READ_TOKEN, WRITE_TOKEN};

fn login(token: &str) -> Login {
    Login::new(HashMap::from([("TOKEN".to_string(), token.to_string())]))
}

fn account(base: &str) -> Account {
    Account::ProtonLocalApi {
        base_url: base.to_string(),
    }
}

fn reader(base: &str) -> ProtonLocalApi {
    ProtonLocalApi::new(&account(base), login(READ_TOKEN), None).unwrap()
}

fn writer(base: &str) -> ProtonLocalApi {
    ProtonLocalApi::new(&account(base), login(READ_TOKEN), Some(login(WRITE_TOKEN))).unwrap()
}

fn search(folder: Option<&str>, limit: u32) -> Search {
    Search {
        folder: folder.map(str::to_string),
        limit,
        ..Search::default()
    }
}

/// The id search gives for the message the service calls `id`.
async fn id_of(a: &ProtonLocalApi, folder: &str, subject: &str) -> String {
    let page = a.search(&search(Some(folder), 50)).await.unwrap();
    page.messages
        .into_iter()
        .find(|m| m.subject.as_deref() == Some(subject))
        .unwrap_or_else(|| panic!("no {subject:?} in {folder}"))
        .id
}

#[tokio::test]
async fn folders_are_the_labels_with_roles_and_counts_asked_with_the_token() {
    let (base, fake) = fake::start().await;
    let folders = reader(&base).folders().await.unwrap();
    let by_name: HashMap<&str, _> = folders.iter().map(|f| (f.name.as_str(), f)).collect();
    assert_eq!(by_name["Inbox"].role, Some("inbox"));
    assert_eq!(by_name["Inbox"].total, Some(2));
    assert_eq!(by_name["Inbox"].unread, Some(1));
    assert_eq!(by_name["Drafts"].role, Some("drafts"));
    assert_eq!(by_name["Spam"].role, Some("junk"));
    assert_eq!(by_name["Starred"].role, Some("flagged"));
    assert_eq!(by_name["All Drafts"].role, None);
    // A nested folder goes by its path; a label is listed too.
    assert_eq!(by_name["Work/Clients"].id, "f1");
    assert_eq!(by_name["Important"].role, None);

    let seen = fake.last("GET", "/v1/mail/labels").unwrap();
    assert_eq!(seen.auth.as_deref(), Some(&*format!("Bearer {READ_TOKEN}")));
}

#[tokio::test]
async fn search_maps_its_conditions_and_pages_by_cursor() {
    let (base, fake) = fake::start().await;
    let a = reader(&base);
    let q = Search {
        folder: Some("INBOX".into()),
        from: Some("ada".into()),
        to: Some("me".into()),
        text: Some("invoice".into()),
        since: Some(mail_review::adapter::Date::parse("2026-11-01").unwrap()),
        before: Some(mail_review::adapter::Date::parse("2026-12-01").unwrap()),
        unread: true,
        limit: 1,
        ..Search::default()
    };
    let _ = a.search(&q).await.unwrap();
    let seen = fake.last("GET", "/v1/mail/messages").unwrap();
    let want: HashMap<String, String> = [
        ("label", "0"),
        ("from", "ada"),
        ("to", "me"),
        ("q", "invoice"),
        ("after", "2026-11-01"),
        // before is exclusive in the tool and inclusive in the service.
        ("before", "2026-11-30T23:59:59Z"),
        ("unread", "true"),
        ("page", "0"),
        ("page_size", "1"),
        ("tz", "UTC"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    assert_eq!(seen.query, want);

    // The fake filters on label only: two in the inbox, a page of one.
    let first = a.search(&search(None, 1)).await.unwrap();
    assert_eq!(first.folder, "Inbox");
    assert_eq!(first.total, 2);
    assert_eq!(first.messages.len(), 1);
    let newest = &first.messages[0];
    assert_eq!(newest.subject.as_deref(), Some("Re: Invoice"));
    assert_eq!(newest.from.as_deref(), Some("me@example.com"));
    assert_eq!(newest.date.as_deref(), Some("2026-12-02T09:00:00Z"));
    assert!(first.method.contains("never bodies"), "{}", first.method);
    let cursor = first.next_cursor.clone().expect("a second page");

    let mut more = search(None, 1);
    more.cursor = Some(cursor.clone());
    let second = a.search(&more).await.unwrap();
    assert_eq!(
        fake.last("GET", "/v1/mail/messages").unwrap().query["page"],
        "1"
    );
    let older = &second.messages[0];
    assert_eq!(older.subject.as_deref(), Some("Invoice"));
    assert!(older.unread && older.has_attachments);
    assert_eq!(older.to, ["me@example.com"]);
    // One conversation, one thread id.
    assert_eq!(older.thread_id, newest.thread_id);
    assert_eq!(second.next_cursor, None);

    // A cursor continues only the search it came from.
    let mut other = search(Some("Drafts"), 1);
    other.cursor = Some(cursor.clone());
    let e = a.search(&other).await.unwrap_err();
    assert!(e.to_string().contains("different search"), "{e}");
    let mut wider = search(None, 2);
    wider.cursor = Some(cursor);
    assert!(a.search(&wider).await.is_err());

    let e = a.search(&search(Some("Nope"), 5)).await.unwrap_err();
    assert!(e.to_string().contains("no folder or label"), "{e}");
    let by_id = a.search(&search(Some("f1"), 5)).await.unwrap();
    assert_eq!(by_id.folder, "Work/Clients");
}

#[tokio::test]
async fn read_gives_headers_text_and_attachments_as_imap_does() {
    let (base, _fake) = fake::start().await;
    let a = reader(&base);
    let id = id_of(&a, "Inbox", "Invoice").await;
    let m = a.read(&id).await.unwrap();
    assert_eq!(m.id, id);
    assert_eq!(m.folder, "Inbox");
    assert_eq!(m.from.as_deref(), Some("Ada Lovelace <ada@example.com>"));
    assert_eq!(m.to, ["me@example.com"]);
    assert_eq!(m.cc, ["Bob <bob@example.com>"]);
    assert_eq!(m.message_id.as_deref(), Some("m1@example.com"));
    assert_eq!(m.in_reply_to, None);
    assert!(m.unread);
    assert_eq!(m.body.source, "text");
    assert_eq!(m.body.text, "Hello, here is the invoice.");
    assert_eq!(m.attachments.len(), 1);
    assert_eq!(m.attachments[0].name.as_deref(), Some("report.pdf"));
    assert_eq!(m.attachments[0].mime_type, "application/pdf");
    assert_eq!(m.attachments[0].size, 1234);

    // HTML only: converted here, links kept as footnotes.
    let reply = a
        .read(&id_of(&a, "Inbox", "Re: Invoice").await)
        .await
        .unwrap();
    assert_eq!(reply.body.source, "html");
    assert!(
        reply.body.text.contains("https://pay.example.com/x"),
        "{}",
        reply.body.text
    );
    assert_eq!(reply.in_reply_to.as_deref(), Some("m1@example.com"));
    // In a user folder as well as the inbox: the first location it has.
    assert_eq!(reply.folder, "Inbox");
    assert_eq!(reply.thread_id, m.thread_id);
}

#[tokio::test]
async fn thread_is_the_conversation_oldest_first_across_folders() {
    let (base, fake) = fake::start().await;
    let a = reader(&base);
    let id = id_of(&a, "Inbox", "Re: Invoice").await;
    let t = a.thread(&id).await.unwrap();
    let conv = fake.last("GET", "/v1/mail/conversations/").unwrap();
    assert_eq!(conv.path, "/v1/mail/conversations/c1");
    assert_eq!(conv.query["bodies"], "true");
    let subjects: Vec<_> = t
        .messages
        .iter()
        .map(|m| m.subject.clone().unwrap())
        .collect();
    assert_eq!(subjects, ["Invoice", "Re: Invoice"]);
    assert_eq!(t.omitted, 0);
    assert!(t.scope.contains("every folder"), "{}", t.scope);
    assert!(t.method.contains("conversation"), "{}", t.method);
    // The ids a thread gives read like any other.
    let first = a.read(&t.messages[0].id).await.unwrap();
    assert_eq!(first.subject.as_deref(), Some("Invoice"));
    assert_eq!(t.thread_id, first.thread_id);
}

#[tokio::test]
async fn a_refused_token_is_a_login_error_without_the_token() {
    let (base, _fake) = fake::start().await;
    let a = ProtonLocalApi::new(&account(&base), login("wrong-token-value"), None).unwrap();
    let e = a.folders().await.unwrap_err();
    assert!(matches!(e, Error::Login(_)), "{e:?}");
    assert!(e.to_string().contains("refused the token"), "{e}");
    assert!(!e.to_string().contains("wrong-token-value"));

    let reach = a.check().await;
    assert_eq!(reach.login, "refused");
    assert!(reach.reachable);
    assert_eq!(reach.service.unwrap().state, "unsealed");
}

#[tokio::test]
async fn a_sealed_service_is_a_locked_error_in_words() {
    let (base, fake) = fake::start().await;
    let a = reader(&base);
    let id = id_of(&a, "Inbox", "Invoice").await;
    fake.set_state("sealed");
    for e in [
        a.folders().await.unwrap_err(),
        a.read(&id).await.unwrap_err(),
        a.search(&search(None, 5)).await.unwrap_err(),
        a.thread(&id).await.unwrap_err(),
    ] {
        match &e {
            Error::Locked { state, message } => {
                assert_eq!(state, "sealed");
                assert!(
                    message.contains("Nothing is wrong with this call"),
                    "{message}"
                );
                assert!(message.contains("unseal"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }
    fake.set_state("logged_out");
    match a.folders().await.unwrap_err() {
        Error::Locked { state, message } => {
            assert_eq!(state, "logged_out");
            assert!(message.contains("log the service in again"), "{message}");
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn status_reports_a_sealed_service_and_never_fails_on_it() {
    let (base, fake) = fake::start().await;
    fake.set_state("sealed");
    let reach = reader(&base).check().await;
    assert!(reach.reachable);
    assert_eq!(reach.login, "ok");
    assert_eq!(reach.error, None);
    let service = reach.service.unwrap();
    assert_eq!(service.state, "sealed");
    assert!(service.meaning.contains("unseals"), "{}", service.meaning);
    assert_eq!(service.writes_enabled, Some(true));

    // With no login lent, /healthz still says how the service is.
    let v = tools::server_status(&account(&base), None).await;
    assert_eq!(v["checked"], true);
    assert_eq!(v["login"], "not tried", "{v}");
    assert_eq!(v["service"]["state"], "sealed", "{v}");
    assert!(
        fake.last("GET", "/healthz").unwrap().auth.is_none(),
        "healthz goes without a token"
    );

    // Nothing listening: unreachable, not an error.
    let v = tools::server_status(&account("http://127.0.0.1:9"), Some(login("t"))).await;
    assert_eq!(v["reachable"], false, "{v}");
}

fn new_draft(subject: &str) -> Draft {
    Draft {
        to: vec!["Ada Lovelace <ada@example.com>".into()],
        cc: vec!["carol@example.com".into()],
        subject: subject.into(),
        body: "Paid, thanks.\n".into(),
        ..Draft::default()
    }
}

#[tokio::test]
async fn a_new_draft_is_saved_with_the_write_token_and_never_sent() {
    let (base, fake) = fake::start().await;
    let a = writer(&base);
    let mut d = new_draft("Re: Invoice");
    d.in_reply_to = Some(id_of(&a, "Inbox", "Invoice").await);
    let v = tools::draft_save(&a, &d, &Token::New).await.unwrap();
    assert_eq!(v["sent"], false);
    assert_eq!(v["already_saved"], false);
    assert_eq!(v["threaded"], true);
    assert_eq!(v["folder"], "Drafts");

    let post = fake.last("POST", "/v1/mail/drafts").unwrap();
    assert_eq!(
        post.auth.as_deref(),
        Some(&*format!("Bearer {WRITE_TOKEN}"))
    );
    assert_eq!(
        post.body,
        json!({
            "from": "me@example.com",
            "to": [{ "name": "Ada Lovelace", "address": "ada@example.com" }],
            "cc": [{ "address": "carol@example.com" }],
            "bcc": [],
            "subject": "Re: Invoice",
            "text": "Paid, thanks.\n",
            "parent_id": "m1",
            "action": "reply",
        })
    );
    // The sender comes from the service's status, read with the read token.
    let status = fake.last("GET", "/v1/status").unwrap();
    assert_eq!(
        status.auth.as_deref(),
        Some(&*format!("Bearer {READ_TOKEN}"))
    );
    // Nothing but the drafts routes is ever written to.
    for s in fake.seen() {
        assert!(
            s.method == "GET" || s.path.starts_with("/v1/mail/drafts"),
            "{s:?}"
        );
    }

    let saved = a.read(v["id"].as_str().unwrap()).await.unwrap();
    assert_eq!(saved.subject.as_deref(), Some("Re: Invoice"));
    assert_eq!(saved.folder, "Drafts");
}

#[tokio::test]
async fn a_save_needs_the_write_token() {
    let (base, fake) = fake::start().await;
    // No write login lent: nothing is asked of the service.
    let e = reader(&base)
        .save_draft(&new_draft("x"), None)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Login(_)), "{e:?}");
    assert!(e.to_string().contains("nothing was saved"), "{e}");
    assert!(fake.seen().is_empty(), "{:?}", fake.seen());

    // The read token is refused on a write route, as the service does when
    // it has a write token.
    let a =
        ProtonLocalApi::new(&account(&base), login(READ_TOKEN), Some(login(READ_TOKEN))).unwrap();
    let e = a.save_draft(&new_draft("x"), None).await.unwrap_err();
    assert!(e.to_string().contains("refused the write token"), "{e}");

    *fake.writes.lock().unwrap() = false;
    let e = writer(&base)
        .save_draft(&new_draft("x"), None)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("--allow-writes"), "{e}");

    *fake.writes.lock().unwrap() = true;
    fake.set_state("sealed");
    let e = writer(&base)
        .save_draft(&new_draft("x"), None)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Locked { .. }), "{e:?}");
}

#[tokio::test]
async fn a_replace_updates_the_draft_in_place_against_its_card() {
    let (base, fake) = fake::start().await;
    let a = writer(&base);
    let old = id_of(&a, "Drafts", "Lunch").await;
    let d = Draft {
        to: vec!["bob@example.com".into()],
        subject: "Lunch".into(),
        body: "Thursday at 1?".into(),
        replace: Some(old.clone()),
        key: Some("apv-1".into()),
        ..Draft::default()
    };
    let preview = tools::draft_preview(&a, &d).await.unwrap();
    let token = Token::read(preview["token"].as_str(), &d).unwrap();
    assert!(matches!(&token, Token::Replace(v) if v.starts_with("proton:")));
    assert_eq!(preview["changes"][3]["before"], "Thursday?");

    let v = tools::draft_save(&a, &d, &token).await.unwrap();
    assert_eq!(v["already_saved"], false, "{v}");
    assert_eq!(v["replaced"], json!(old));
    assert_eq!(v["id"], json!(old), "updated in place, it keeps its id");
    assert!(v["method"].as_str().unwrap().contains("in place"), "{v}");
    let put = fake.last("PUT", "/v1/mail/drafts/").unwrap();
    assert_eq!(put.path, "/v1/mail/drafts/d1");
    assert_eq!(put.auth.as_deref(), Some(&*format!("Bearer {WRITE_TOKEN}")));
    assert_eq!(put.body["from"], "me@example.com");
    assert!(put.body.get("parent_id").is_none());
    assert_eq!(fake.message("d1").unwrap()["text"], "Thursday at 1?");

    // The same approved call again: the draft already holds it.
    let again = tools::draft_save(&a, &d, &token).await.unwrap();
    assert_eq!(again["already_saved"], true, "{again}");

    // A person edits the draft after the card was shown: stale.
    let preview = tools::draft_preview(&a, &d).await.unwrap();
    let token = Token::read(preview["token"].as_str(), &d).unwrap();
    fake.edit("d1", |m| m["text"] = json!("Friday instead?"));
    let puts = fake.seen().iter().filter(|s| s.method == "PUT").count();
    let e = tools::draft_save(&a, &d, &token).await.unwrap_err();
    assert!(matches!(e, Error::Stale(_)), "{e:?}");
    assert_eq!(
        fake.seen().iter().filter(|s| s.method == "PUT").count(),
        puts,
        "nothing was written"
    );

    // A message that is not a draft cannot be replaced.
    let not_draft = Draft {
        replace: Some(id_of(&a, "Inbox", "Invoice").await),
        ..d.clone()
    };
    let e = a
        .draft_version(not_draft.replace.as_deref().unwrap())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("not a draft"), "{e}");
}

#[tokio::test]
async fn the_same_approved_call_saves_one_draft() {
    let (base, fake) = fake::start().await;
    let a = writer(&base);
    let d = Draft {
        key: Some("apv-7".into()),
        ..new_draft("Quarterly report")
    };
    let first = a.save_draft(&d, None).await.unwrap();
    assert!(!first.already_saved);
    let second = a.save_draft(&d, None).await.unwrap();
    assert!(second.already_saved, "{second:?}");
    assert_eq!(second.id, first.id);
    let posts = fake.seen().iter().filter(|s| s.method == "POST").count();
    assert_eq!(posts, 1);

    // A different body is a different draft.
    let other = Draft {
        body: "Another.".into(),
        ..d
    };
    assert!(!a.save_draft(&other, None).await.unwrap().already_saved);
}

#[tokio::test]
async fn ids_are_checked_and_an_imap_id_is_refused_by_name() {
    let (base, fake) = fake::start().await;
    let a = reader(&base);
    let imap = imap_id::MessageId {
        folder: "INBOX".into(),
        uidvalidity: 1,
        uid: 2,
    }
    .mint();
    for e in [
        a.read(&imap).await.unwrap_err(),
        a.thread(&imap).await.unwrap_err(),
    ] {
        assert!(e.to_string().contains("from an IMAP account"), "{e}");
    }
    assert!(fake.seen().is_empty(), "refused before any request");

    let id = id_of(&a, "Inbox", "Invoice").await;
    fake.messages.lock().unwrap().retain(|m| m["id"] != "m1");
    let e = a.read(&id).await.unwrap_err();
    assert!(matches!(e, Error::Gone(_)), "{e:?}");
}

#[tokio::test]
async fn the_tools_answer_in_the_imap_shapes() {
    let (base, _fake) = fake::start().await;
    let b = tools::backend(&account(&base), login(READ_TOKEN), None).unwrap();
    let v = b.call("search", &json!({ "limit": 1 })).await.unwrap();
    let keys = |v: &Value| {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(
        keys(&v),
        ["folder", "messages", "method", "next_cursor", "total"]
    );
    assert_eq!(
        keys(&v["messages"][0]),
        [
            "date",
            "from",
            "has_attachments",
            "id",
            "subject",
            "thread_id",
            "to",
            "unread"
        ]
    );
    let id = v["messages"][0]["id"].clone();
    let m = b.call("read", &json!({ "id": id })).await.unwrap();
    assert_eq!(
        keys(&m),
        [
            "attachments",
            "body",
            "cc",
            "date",
            "folder",
            "from",
            "id",
            "in_reply_to",
            "message_id",
            "subject",
            "thread_id",
            "to",
            "unread"
        ]
    );
    let t = b.call("thread", &json!({ "id": id })).await.unwrap();
    assert_eq!(
        keys(&t),
        ["messages", "method", "omitted", "scope", "thread_id"]
    );
}
