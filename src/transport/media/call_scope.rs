//! Client-side provenance for a Realm or private Sidecar Call. The Station still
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
            "Call requires a Realm or Sidecar Realm scope".into(),
        ));
    };
    let genesis = own.committed_event_get(&realm_id.event_id()).await?;
    if genesis.session() != own.session()? || genesis.request() != &realm_id.event_id() {
        return Err(garth::Error::Protocol(
            "Realm Genesis belongs to another request or session".into(),
        ));
    }
    let is_sidecar = genesis.value().is_ok_and(|row| {
        row.reducer_input()
            .is_some_and(arkret_sdk::Event::is_sidecar_genesis)
    });
    if is_sidecar {
        let stream = arkret_sdk::StreamRef::Realm {
            realm_id: realm_id.clone(),
        };
        let snapshot = own.snapshot_head(&stream).await?;
        garth::own_station_results::consume_bound_snapshot(&snapshot, &stream)?;
        let (reference, _) = snapshot
            .value()?
            .sidecar_history_definition()
            .map_err(|e| garth::Error::Protocol(e.to_string()))?;
        let origin =
            garth::own_station_results::read_sidecar_history_create(own, &snapshot, &reference)
                .await?;
        if origin.full()?.event.actor_id.as_account_id() != Some(own.session()?.account_id()) {
            return Err(garth::Error::Protocol(
                "Sidecar belongs to another owner".into(),
            ));
        }
        own.check_session()?;
        return Ok(());
    }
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
    if scope.validate_chat().is_err() || own.session()?.account_id() != authority {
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

pub(crate) fn parent_scope(realm: &str) -> anyhow::Result<ScopeRef> {
    Ok(ScopeRef::Realm {
        realm_id: RealmId::new(realm.to_owned())?,
    })
}
