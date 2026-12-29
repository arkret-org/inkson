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
fn attachment_failure_classifier_separates_missing_material_without_trusting_detail() {
    let spoofed = "forbidden revoked pending epoch history_grant";
    let api = |status| {
        anyhow::Error::new(arkret_sdk::http_client::Error::Api {
            status,
            error: Box::new(arkret_sdk::Problem::from_code("not_found", spoofed)),
            retry_after: None,
        })
    };
    assert_eq!(
        ReadFailure::original(api(404)),
        ReadFailure::OriginalUnavailable
    );
    assert_eq!(ReadFailure::blob(api(404)), ReadFailure::BlobUnavailable);
    assert_eq!(ReadFailure::blob(api(403)), ReadFailure::AccessDenied);
    assert_eq!(ReadFailure::classify(api(401)), ReadFailure::Failed);
    assert_eq!(
        ReadFailure::classify(anyhow::anyhow!(spoofed)),
        ReadFailure::Failed
    );
    for kind in [ReadFailure::WaitingMaterial, ReadFailure::NoAttachmentKey] {
        assert_eq!(
            ReadFailure::classify(anyhow::Error::new(kind).context("history")),
            kind
        );
    }
}

#[derive(Clone, Copy)]
enum FileHandoff {
    Overlap,
    Gap,
    Cancel,
}

/// Exercise real row owners, demand, resource cancellation and shared transfers.
/// A gated range recorder stands in for the authorized ciphertext transport.
/// No HTTP, original authentication, decryption or OS save occurs here.
fn file_demand_ranges(handoff: FileHandoff) {
    use std::cell::{Cell, RefCell};

    use crate::attachments::artifact::Builder;
    use crate::attachments::received::{Downloads, Segments};
    use crate::presentation::widgets::resource;

    let executor = Rc::new(glory::core::executor::Executor::new(256));
    let app = glory::App::with_host(executor.clone(), glory::render::memory::Memory::new);
    let pump = || {
        for _ in 0..64 {
            executor.poll_one();
            app.flush().unwrap();
        }
    };
    struct InFlight {
        cancelled: Rc<Cell<usize>>,
        finished: bool,
    }
    impl Drop for InFlight {
        fn drop(&mut self) {
            if !self.finished {
                self.cancelled.set(self.cancelled.get() + 1);
            }
        }
    }
    let cancelled = Rc::new(Cell::new(0));
    let requests = FileRequests::default();
    let key = (
        1,
        arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [1; 32]),
        arkret_sdk::BlobRef::from_sha256([2; 32]),
        arkret_sdk::ContentBlockKind::File,
    );
    let downloads = Rc::new(Downloads::default());
    let gate = Rc::new(tokio::sync::Semaphore::new(0));
    let ranges = Rc::new(RefCell::new(Vec::new()));
    let saves = Rc::new(Cell::new(0));
    let segments = Segments::new(3 * 1024 * 1024 + 11, 262_144).unwrap();
    let mount = |row: &Scope| {
        let intent = requests.clone();
        let target = key.clone();
        let cache = downloads.clone();
        let gate = gate.clone();
        let observed = ranges.clone();
        let cancelled = cancelled.clone();
        let loaded = resource(row, move || {
            let demand = intent.demand(&target);
            let cache = cache.clone();
            let gate = gate.clone();
            let observed = observed.clone();
            let cancelled = cancelled.clone();
            async move {
                if demand.is_none() {
                    return Err("original unavailable".to_owned());
                }
                cache
                    .get_for(demand.as_ref(), "same-authorized-file".into(), async move {
                        let mut body = Builder::new("application/octet-stream", false)?;
                        for batch in segments.batches() {
                            observed.borrow_mut().push((
                                segments.offset(batch.start),
                                segments.offset(batch.end) - 1,
                            ));
                            if batch.start == 0 {
                                let mut request = InFlight {
                                    cancelled: cancelled.clone(),
                                    finished: false,
                                };
                                drop(gate.acquire().await?);
                                request.finished = true;
                            }
                            body.push(&vec![0_u8; segments.length(&batch)])?;
                        }
                        Ok(body)
                    })
                    .await
                    .map(|body| body.size())
                    .map_err(|_| "transfer failed".to_owned())
            }
        });
        let data = loaded.data;
        let demand = requests.clone();
        let target = key.clone();
        let consumed = saves.clone();
        row.effect(move || {
            if let Some(Ok(size)) = data.get() {
                assert_eq!(size, 3_145_947);
                if demand.take(&target) {
                    consumed.set(consumed.get() + 1);
                }
            }
        });
        loaded
    };
    requests.begin(&key);
    requests.set_waiting(&key, true);
    let first = app.scope().child().unwrap();
    let retry = mount(&first);
    pump();
    assert_eq!(
        retry.data.get_untracked(),
        Some(Err("original unavailable".to_owned()))
    );
    assert!(ranges.borrow().is_empty());
    requests.set_waiting(&key, false);
    retry.reload();
    pump();
    let expected = [
        (0, 1_048_639),
        (1_048_640, 2_097_279),
        (2_097_280, 3_145_919),
        (3_145_920, 3_145_946),
    ];
    assert_eq!(ranges.borrow().as_slice(), &expected[..1]);
    let next = app.scope().child().unwrap();
    if matches!(handoff, FileHandoff::Overlap) {
        let _ = mount(&next);
        pump();
    }
    if matches!(handoff, FileHandoff::Cancel) {
        assert!(requests.take(&key));
    }
    first.dispose();
    pump();
    if matches!(handoff, FileHandoff::Gap) {
        assert!(requests.requested(&key));
        let _ = mount(&next);
        pump();
    }
    gate.add_permits(1);
    pump();
    if matches!(handoff, FileHandoff::Cancel) {
        assert_eq!(cancelled.get(), 1);
        assert_eq!(saves.get(), 0);
        assert_eq!(ranges.borrow().as_slice(), &expected[..1]);
    } else {
        assert_eq!(saves.get(), 1);
        assert_eq!(
            ranges.borrow().as_slice(),
            &expected[..],
            "interrupted first ranges: {}",
            cancelled.get()
        );
        assert_eq!(cancelled.get(), 0);
    }
    assert!(!requests.requested(&key));
}

#[test]
fn file_demand_preserves_range_order_across_a_row_owner_gap() {
    file_demand_ranges(FileHandoff::Gap);
}

#[test]
fn file_demand_shares_ranges_with_an_overlapping_row_owner() {
    file_demand_ranges(FileHandoff::Overlap);
}

#[test]
fn file_demand_explicit_cancel_stops_after_the_inflight_range() {
    file_demand_ranges(FileHandoff::Cancel);
}
