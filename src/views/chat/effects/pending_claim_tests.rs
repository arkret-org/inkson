use super::*;
#[test]
fn cancelled_owner_releases_its_unfinished_read_before_or_after_first_poll() {
    for poll_first in [false, true] {
        let executor = Rc::new(glory::core::executor::Executor::new(256));
        let app = glory::App::with_host(executor.clone(), glory::render::memory::Memory::new);
        let key = app.scope().cage("pending-key".to_owned());
        let owner = app.scope().child().unwrap();
        let claim = PendingStringClaim::new(key);
        owner
            .spawn(async move {
                let _claim = claim;
                std::future::pending::<()>().await;
            })
            .unwrap();
        if poll_first {
            let _ = executor.poll_one();
        }
        assert_eq!(key.get_untracked(), "pending-key");
        owner.dispose();
        assert!(key.get_untracked().is_empty());
        assert!(app.scope().is_alive());
    }
}
#[test]
fn completed_or_superseded_read_never_releases_the_current_key() {
    let app = glory::App::memory();
    let key = app.scope().cage("same-key".to_owned());
    let mut completed = PendingStringClaim::new(key);
    completed.complete();
    drop(completed);
    assert_eq!(key.get_untracked(), "same-key");
    let stale = PendingStringClaim::new(key);
    assert!(stale.is_current());
    key.revise(|value| *value = "different-key".into());
    key.revise(|value| *value = "same-key".into());
    assert!(!stale.is_current());
    drop(stale);
    assert_eq!(
        key.get_untracked(),
        "same-key",
        "an old same-key claim must not erase its replacement"
    );
}
#[test]
fn initial_sync_releases_only_an_unfinished_matching_attempt() {
    let app = glory::App::memory();
    let requested = app.scope().cage(true);
    let finished = app.scope().cage(false);
    drop(PendingInitialSyncClaim::new(requested, finished));
    assert!(!requested.get_untracked());
    requested.revise(|value| *value = true);
    let completed = PendingInitialSyncClaim::new(requested, finished);
    finished.revise(|value| *value = true);
    drop(completed);
    assert!(requested.get_untracked());
    finished.revise(|value| *value = false);
    let replaced = PendingInitialSyncClaim::new(requested, finished);
    requested.revise(|value| *value = false);
    requested.revise(|value| *value = true);
    drop(replaced);
    assert!(requested.get_untracked());
}
