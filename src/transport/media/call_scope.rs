//! Client-side provenance for an ordinary Realm Call. The Station still
//! decides current membership, grants, media assignment and freshness.

use std::cell::RefCell;
use std::collections::VecDeque;

use arkret_sdk::http_client::own_station_results::{
    BoundOwnStationResponse, OwnStationStateClient,
};
use arkret_sdk::{AccountId, CallId, CommittedEventView, EventId, RealmId, ScopeRef};

const MAX_SCOPES: usize = 32;

type AcceptedCallCreate = BoundOwnStationResponse<EventId, CommittedEventView>;

struct CallOrigin {
    call_id: CallId,
    scope: ScopeRef,
    accepted: AcceptedCallCreate,
}

thread_local! {
    // This caches only the immutable origin, never a current membership or
    // media decision. Its authenticated session must match on each use.
    static ORIGINS: RefCell<VecDeque<CallOrigin>> = const { RefCell::new(VecDeque::new()) };
}

pub(crate) async fn require_call_realm(
    own: &OwnStationStateClient,
    scope: &ScopeRef,
) -> garth::Result<()> {
    let ScopeRef::Realm { realm_id } = scope else {
        return Err(garth::Error::Protocol(
            "Call requires an ordinary Realm scope".into(),
        ));
    };
    garth::own_station_results::read_collaboration_realm_genesis(own, realm_id)
        .await?
        .value()?;
    own.check_session()?;
    Ok(())
}

pub(crate) async fn require_call_origin(
    own: &OwnStationStateClient,
    scope: &ScopeRef,
    call: &CallId,
    authority: &AccountId,
) -> garth::Result<()> {
    if !matches!(scope, ScopeRef::Realm { .. }) || own.session()?.account_id() != authority {
        return Err(garth::Error::Protocol(
            "Call scope or account does not match the active session".into(),
        ));
    }
    let session = own.session()?;
    if ORIGINS.with_borrow_mut(|entries| {
        entries
            .retain(|entry| entry.accepted.session() == session && entry.accepted.value().is_ok());
        entries
            .iter()
            .any(|entry| &entry.call_id == call && &entry.scope == scope)
    }) {
        return Ok(());
    }
    let accepted = garth::own_station_results::read_call_create(own, scope, call).await?;
    own.check_session()?;
    accepted.value()?;
    ORIGINS.with_borrow_mut(|entries| {
        entries.retain(|entry| &entry.call_id != call || &entry.scope != scope);
        while entries.len() >= MAX_SCOPES {
            entries.pop_front();
        }
        entries.push_back(CallOrigin {
            call_id: call.clone(),
            scope: scope.clone(),
            accepted,
        });
    });
    Ok(())
}

pub(crate) fn ordinary_scope(realm: &str) -> anyhow::Result<ScopeRef> {
    Ok(ScopeRef::Realm {
        realm_id: RealmId::new(realm.to_owned())?,
    })
}
