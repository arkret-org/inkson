use super::*;
#[test]
fn historical_attachment_retries_for_new_keys_without_reloading_for_public_proof_updates() {
    use std::cell::Cell;
    let executor = Rc::new(glory::core::executor::Executor::new(256));
    let app = glory::App::with_host(executor.clone(), glory::render::memory::Memory::new);
    let pulse = app.scope().cage(0_u64);
    let cache = crate::mls::historical_content::HistoricalContentRosters::default();
    let observed = cache.clone();
    let revision =
        observe_history_key_revision(app.scope(), pulse, move || observed.content_key_revision());
    let calls = Rc::new(Cell::new(0_u64));
    let requested = calls.clone();
    let loaded = crate::presentation::widgets::resource(app.scope(), move || {
        let revision = revision.get();
        requested.set(requested.get() + 1);
        async move {
            if revision == 0 {
                Err("key pending".to_owned())
            } else {
                Ok(revision)
            }
        }
    });
    let settle = || {
        for _ in 0..64 {
            executor.poll_one();
            app.flush().unwrap();
        }
    };
    settle();
    assert_eq!(
        loaded.data.get_untracked(),
        Some(Err("key pending".to_owned()))
    );
    assert_eq!(calls.get(), 1);
    cache.advance_projection_revision_for_test();
    pulse.revise(|value| *value += 1);
    settle();
    assert_eq!(calls.get(), 1);
    cache.note_keys_changed();
    pulse.revise(|value| *value += 1);
    settle();
    assert_eq!(loaded.data.get_untracked(), Some(Ok(1)));
    assert_eq!(calls.get(), 2);
    pulse.revise(|value| *value += 1);
    settle();
    assert_eq!(calls.get(), 2);
}
async fn settle(
    app: &glory::ui::App,
    executor: &glory::core::executor::Executor,
    selection: Cage<TextPageSelection>,
    loaded: Cage<LoadedTextPage>,
    identity: &str,
    index: u64,
) -> String {
    for _ in 0..200 {
        for _ in 0..32 {
            executor.poll_one();
            app.flush().unwrap();
        }
        assert_eq!(selection.get_untracked(), (identity.to_owned(), index));
        if let Some((binding, result)) = loaded.get_untracked()
            && binding == (identity.to_owned(), index)
        {
            return result.unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    panic!("verified reader did not settle to the selected artifact/page");
}
#[tokio::test]
async fn verified_text_page_survives_parent_updates_and_resets_only_for_new_artifact() {
    let mut builder = crate::attachments::artifact::Builder::new("text/plain", false).unwrap();
    builder.push(&vec![b'a'; 65536]).unwrap();
    builder.push(b"last page sentinel").unwrap();
    let first = builder.finish().await.unwrap();
    let executor = Rc::new(glory::core::executor::Executor::new(256));
    let app = glory::App::with_host(executor.clone(), glory::render::memory::Memory::new);
    let artifact = app.scope().cage(first.clone());
    let pulse = app.scope().cage(0_u64);
    let (selection, loaded) = verified_text_page(app.scope(), artifact);
    assert_eq!(
        settle(&app, &executor, selection, loaded, &first.url, 0)
            .await
            .len(),
        65536
    );
    selection.revise(|value| *value = (first.url.clone(), 1));
    assert_eq!(
        settle(&app, &executor, selection, loaded, &first.url, 1).await,
        "last page sentinel"
    );
    for value in 1..=4 {
        pulse.revise(|pulse| *pulse = value);
        assert_eq!(
            settle(&app, &executor, selection, loaded, &first.url, 1).await,
            "last page sentinel"
        );
    }
    let mut builder = crate::attachments::artifact::Builder::new("text/plain", false).unwrap();
    builder.push(b"replacement artifact").unwrap();
    let replacement = builder.finish().await.unwrap();
    artifact.revise(|value| *value = replacement.clone());
    app.flush().unwrap();
    assert_eq!(
        settle(&app, &executor, selection, loaded, &replacement.url, 0).await,
        "replacement artifact"
    );
}

#[test]
fn attachment_failure_classifier_separates_pending_grant_and_revoked() {
    assert_eq!(
        classify_attachment_failure("decryption_pending: waiting for recovery epoch"),
        AttachmentFailureKind::WaitingMaterial
    );
    assert_eq!(
        classify_attachment_failure("attachment key undisclosed by ak.mls.history_grant"),
        AttachmentFailureKind::OutsideHistoryGrant
    );
    assert_eq!(
        classify_attachment_failure("403 forbidden: membership revoked"),
        AttachmentFailureKind::AccessRevoked
    );
    assert_eq!(
        classify_attachment_failure("blob digest mismatch"),
        AttachmentFailureKind::Failed
    );
}
