use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::*;

#[tokio::test(flavor = "current_thread")]
async fn owned_agent_inventory_read_recovers_without_inventing_entries() {
    let reads = Cell::new(0);
    let waits = RefCell::new(Vec::new());
    let result = read_owned_agents_with_retry(
        || Ok(()),
        || {
            reads.set(reads.get() + 1);
            std::future::ready(if reads.get() == 1 {
                Err(anyhow::anyhow!("temporary read failure"))
            } else {
                Ok(std::collections::BTreeMap::<String, String>::new())
            })
        },
        |ms| {
            waits.borrow_mut().push(ms);
            std::future::ready(())
        },
    )
    .await
    .unwrap();
    assert!(result.is_empty(), "verified empty inventory remains empty");
    assert_eq!(reads.get(), 2);
    assert_eq!(*waits.borrow(), vec![500]);
}

#[tokio::test(flavor = "current_thread")]
async fn owned_agent_inventory_read_failure_is_bounded_and_not_an_empty_success() {
    let reads = Cell::new(0);
    let waits = RefCell::new(Vec::new());
    let error = read_owned_agents_with_retry(
        || Ok(()),
        || {
            reads.set(reads.get() + 1);
            std::future::ready(Err::<(), _>(anyhow::anyhow!("unavailable")))
        },
        |ms| {
            waits.borrow_mut().push(ms);
            std::future::ready(())
        },
    )
    .await
    .unwrap_err();
    assert_eq!(error.to_string(), "unavailable");
    assert_eq!(reads.get(), 8);
    assert_eq!(
        *waits.borrow(),
        vec![500, 1000, 2000, 2000, 2000, 2000, 2000]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn owned_agent_inventory_read_cannot_publish_or_retry_after_fence_change() {
    for change_during_read in [true, false] {
        let valid = Cell::new(true);
        let reads = Cell::new(0);
        let result = read_owned_agents_with_retry(
            || {
                anyhow::ensure!(valid.get(), "account, Station or session changed");
                Ok(())
            },
            || {
                reads.set(reads.get() + 1);
                if change_during_read {
                    valid.set(false);
                    std::future::ready(Ok(1))
                } else {
                    std::future::ready(Err(anyhow::anyhow!("temporary failure")))
                }
            },
            |_| {
                valid.set(false);
                std::future::ready(())
            },
        )
        .await;
        assert!(result.unwrap_err().to_string().contains("session changed"));
        assert_eq!(reads.get(), 1, "stale read must never publish or retry");
    }
}

#[derive(Clone)]
struct TimelineControl {
    signals: Rc<RefCell<Option<TimelineSignals>>>,
    builds: Rc<Cell<usize>>,
}

#[derive(Clone, Copy)]
struct TimelineSignals {
    incoming: Cage<Vec<ChatMessage>>,
    messages: Cage<Vec<ChatMessage>>,
    realm: Cage<String>,
    cursor: Cage<String>,
    epoch: Cage<u64>,
}

fn row(id: &str, realm: &str) -> ChatMessage {
    ChatMessage {
        protocol_content: None,
        local_scope: None,
        realm_id: realm.to_owned(),
        id: id.to_owned(),
        protocol_message_id: Some(id.to_owned()),
        actor_id: None,
        sender: "fixture".to_owned(),
        executed_by: None,
        body: "fixture".to_owned(),
        content_format: None,
        timestamp: "00:00".to_owned(),
        created_at: None,
        strand_id: "fixture-strand".to_owned(),
        reply_to: None,
        reactions: Vec::new(),
        redacted: false,
        edited: false,
        revisions: Vec::new(),
        revision_source: None,
        pending: false,
        failed: false,
        error: None,
        mentions: Vec::new(),
        crypto_state: MessageCryptoState::Plaintext,
    }
}

fn timeline_harness(scope: &Scope, control: TimelineControl) -> View {
    let incoming = scope.cage((Vec::new)());
    let messages = scope.cage((Vec::new)());
    let realm = scope.cage("selected".to_owned());
    let cursor = scope.cage(String::new());
    let epoch = scope.cage(0_u64);
    let ordinary = scope.bond(move || {
        control.builds.set(control.builds.get() + 1);
        let mut rows = messages.get().clone();
        merge_chat_messages(&mut rows, incoming.get());
        rows
    });
    local_ordinary_timeline(scope, realm.into(), ordinary, messages, cursor, epoch);
    *control.signals.borrow_mut() = Some(TimelineSignals {
        incoming,
        messages,
        realm,
        cursor,
        epoch,
    });
    let count = messages.get().len();
    Box::new(text().content(count.to_string()))
}

fn settle(dom: &glory::App) {
    for _ in 0..6 {
        dom.flush().unwrap();
    }
}

#[test]
fn ordinary_memo_updates_without_cursor_change_and_settles_feedback() {
    let control = TimelineControl {
        signals: Rc::new(RefCell::new(None)),
        builds: Rc::new(Cell::new(0)),
    };
    let dom = glory::App::memory();
    let capture = control.clone();
    dom.mount(widget(move |scope| {
        timeline_harness(scope, capture.clone()).build(scope)
    }))
    .unwrap();
    dom.flush().unwrap();
    settle(&dom);
    let signals = control.signals.borrow().unwrap();
    let mut queued = row("message", "selected");
    queued.pending = true;
    let other = row("other", "other-realm");
    {
        {
            let next_value = "opaque-ready".to_owned();
            signals.cursor.revise(|value| *value = next_value);
        };
        {
            let next_value = vec![queued, other];
            signals.incoming.revise(|value| *value = next_value);
        };
    };
    settle(&dom);
    {
        assert_eq!(signals.messages.get().len(), 1);
        assert!(signals.messages.get()[0].pending);
    };
    let mut accepted = row("message", "selected");
    accepted.edited = true;
    accepted.body = "verified revision".to_owned();
    accepted.revisions = vec!["fixture".to_owned()];
    accepted.reactions = vec![("+1".to_owned(), vec!["fixture".to_owned()])];
    {
        let next_value = vec![accepted.clone()];
        signals.incoming.revise(|value| *value = next_value);
    };
    settle(&dom);
    {
        let rows = signals.messages.get();
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].pending);
        assert!(rows[0].edited);
        assert_eq!(rows[0].body, "verified revision");
        assert_eq!(rows[0].reactions, accepted.reactions);
        assert_eq!(signals.cursor.get(), "opaque-ready");
        assert_eq!(signals.epoch.get(), 0);
    };
    let builds = control.builds.get();
    settle(&dom);
    {
        let next_value = "reminted-ready".to_owned();
        signals.cursor.revise(|value| *value = next_value);
    };
    settle(&dom);
    assert_eq!(control.builds.get(), builds);
    accepted.redacted = true;
    accepted.body.clear();
    {
        let next_value = vec![accepted];
        signals.incoming.revise(|value| *value = next_value);
    };
    settle(&dom);
    assert!(signals.messages.get()[0].redacted);
    let builds = control.builds.get();
    settle(&dom);
    assert_eq!(control.builds.get(), builds);
}

#[test]
fn ordinary_memo_preserves_readiness_and_realm_switch() {
    let control = TimelineControl {
        signals: Rc::new(RefCell::new(None)),
        builds: Rc::new(Cell::new(0)),
    };
    let dom = glory::App::memory();
    let capture = control.clone();
    dom.mount(widget(move |scope| {
        timeline_harness(scope, capture.clone()).build(scope)
    }))
    .unwrap();
    dom.flush().unwrap();
    settle(&dom);
    let signals = control.signals.borrow().unwrap();
    {
        {
            let next_value = vec![row("first", "selected"), row("second", "next")];
            signals.incoming.revise(|value| *value = next_value);
        };
    };
    settle(&dom);
    assert!(signals.messages.get().is_empty());
    {
        let next_value = 1;
        signals.epoch.revise(|value| *value = next_value);
    };
    settle(&dom);
    {
        assert_eq!(signals.messages.get().len(), 1);
        let steps = super::super::model::MERGE_INDEX_STEPS.with(Cell::get);
        signals.epoch.revise(|epoch| *epoch += 1);
        settle(&dom);
        assert_eq!(
            super::super::model::MERGE_INDEX_STEPS.with(Cell::get),
            steps
        );
        {
            let next_value = "next".to_owned();
            signals.realm.revise(|value| *value = next_value);
        };
    };
    settle(&dom);
    {
        let rows = signals.messages.get();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().any(|row| row.id == "second"));
    };
}
