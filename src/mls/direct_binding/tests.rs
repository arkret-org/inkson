#[tokio::test]
async fn direct_queries_coordinate_same_pair_without_weakening_invalidation() {
    let account = |name: &str| {
        arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new(format!("ak:did_core:web:{name}.example")).unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:query-coordination-station.example")
                .unwrap(),
        )
    };
    let owner = account("query-coordination-owner");
    let peer = arkret_sdk::contact_operations::ContactPeer::Human {
        account_id: account("query-coordination-peer"),
    };
    let other = arkret_sdk::contact_operations::ContactPeer::Human {
        account_id: account("query-coordination-other-peer"),
    };
    let first = coordinate_query(&owner, &peer).await.unwrap();
    let sequence = begin_query(&owner, &peer).unwrap();
    let waiting = coordinate_query(&owner, &peer);
    tokio::pin!(waiting);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(10), &mut waiting)
            .await
            .is_err()
    );
    assert!(query_is_current(&owner, &peer, sequence));
    let independent = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        coordinate_query(&owner, &other),
    )
    .await
    .unwrap()
    .unwrap();
    drop(independent);
    drop(first);
    let second = waiting.await.unwrap();
    let next = begin_query(&owner, &peer).unwrap();
    assert!(!query_is_current(&owner, &peer, sequence));
    assert!(query_is_current(&owner, &peer, next));
    invalidate_query(&owner, &peer);
    assert!(!query_is_current(&owner, &peer, next));
    drop(second);
}

use super::*;

#[tokio::test]
async fn direct_queries_serialize_same_pair_without_masking_invalidation() {
    let account = crate::test_support::authority_at_station(
        "ak:did_core:web:query-lock.example",
        crate::test_support::SERVER_STATION_ID,
    );
    let peer = arkret_sdk::contact_operations::ContactPeer::Human {
        account_id: crate::test_support::authority_at_station(
            "ak:did_core:web:query-peer.example",
            crate::test_support::SERVER_STATION_ID,
        ),
    };
    let foreground = query_lock(&account, &peer).unwrap();
    let background = query_lock(&account, &peer).unwrap();
    assert!(std::sync::Arc::ptr_eq(&foreground, &background));
    let guard = foreground.lock().await;
    let first = begin_query(&account, &peer).unwrap();
    let waiting = background.lock();
    tokio::pin!(waiting);
    assert!(futures_util::poll!(&mut waiting).is_pending());
    assert!(query_is_current(&account, &peer, first));

    let mut other_station = account.clone();
    other_station.station_id =
        arkret_sdk::DidCoreId::new("ak:did_core:web:query-other-station.example").unwrap();
    assert!(
        query_lock(&other_station, &peer)
            .unwrap()
            .try_lock()
            .is_ok()
    );
    invalidate_query(&account, &peer);
    assert!(!query_is_current(&account, &peer, first));
    drop(guard);
    let _next_guard = waiting.await;
    let second = begin_query(&account, &peer).unwrap();
    assert!(query_is_current(&account, &peer, second));
    assert!(!query_is_current(&account, &peer, first));
}
