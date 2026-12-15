//! Inkson's private navigation preferences inside the registered encrypted
//! `ak.client.ui_state` cell. These never author Realm/Space/Strand changes.
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const FIELD: &str = "org.arkret.inkson.realm_navigation";
const LOCAL_CACHE: &str = "realm_navigation_preferences.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NavigationKind {
    Boards,
    Chats,
}
impl NavigationKind {
    fn key(self) -> &'static str {
        match self {
            Self::Boards => "boards",
            Self::Chats => "chats",
        }
    }
    fn valid(self, id: &str) -> bool {
        match self {
            Self::Boards => arkret_sdk::SpaceId::new(id).is_ok(),
            Self::Chats => arkret_sdk::StrandId::new(id).is_ok(),
        }
    }
}

/// A move intent is reapplied to the latest decrypted CAS value, rather than
/// overwriting another device's entire UI preferences with a stale array.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NavigationMove {
    pub id: String,
    pub realm: String,
    pub kind: NavigationKind,
    pub visible: Vec<String>,
    pub moved: String,
    pub target: String,
    pub after: bool,
    #[serde(default)]
    pub reset: bool,
}
impl NavigationMove {
    pub fn valid(&self) -> bool {
        arkret_sdk::RealmId::new(&self.realm).is_ok()
            && (self.reset
                || (self.moved != self.target
                    && self.kind.valid(&self.moved)
                    && self.kind.valid(&self.target)
                    && self.visible.contains(&self.moved)
                    && self.visible.contains(&self.target)
                    && self.visible.iter().all(|id| self.kind.valid(id))))
    }
}

/// Only the named Inkson preference is interpreted. Unrelated UI cells,
/// unknown clients and malformed individual rank entries survive a read.
#[derive(Default)]
struct RealmNavigation {
    boards: BTreeMap<arkret_sdk::SpaceId, String>,
    chats: BTreeMap<arkret_sdk::StrandId, String>,
}

fn read_ranks<T: serde::de::DeserializeOwned + Ord>(
    entries: Option<&Value>,
) -> BTreeMap<T, String> {
    entries
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(id, value)| {
            let rank = value.as_str()?;
            if rank.is_empty()
                || rank.len() > 128
                || !rank.bytes().all(|byte| byte.is_ascii_alphanumeric())
            {
                return None;
            }
            let id = serde_json::from_value(Value::String(id.clone())).ok()?;
            Some((id, rank.to_owned()))
        })
        .collect()
}

impl RealmNavigation {
    fn read(ui: &Value, realm: &str) -> Self {
        let Some(section) = ui
            .get(FIELD)
            .filter(|section| section.get("version").and_then(Value::as_u64) == Some(1))
            .and_then(|section| section.get("realms"))
            .and_then(|realms| realms.get(realm))
        else {
            return Self::default();
        };
        Self {
            boards: read_ranks(section.get("boards")),
            chats: read_ranks(section.get("chats")),
        }
    }

    fn ranks(self, kind: NavigationKind) -> BTreeMap<String, String> {
        match kind {
            NavigationKind::Boards => self
                .boards
                .into_iter()
                .map(|(id, rank)| (id.into_string(), rank))
                .collect(),
            NavigationKind::Chats => self
                .chats
                .into_iter()
                .map(|(id, rank)| (id.into_string(), rank))
                .collect(),
        }
    }
}

fn navigation_order(ranks: &BTreeMap<String, String>) -> Vec<String> {
    let mut ids: Vec<_> = ranks.keys().cloned().collect();
    ids.sort_by(|left, right| ranks[left].cmp(&ranks[right]).then(left.cmp(right)));
    ids
}

fn rebalance_ranks(ids: &[String]) -> BTreeMap<String, String> {
    let step = u64::MAX / (ids.len() as u64 + 1);
    ids.iter()
        .enumerate()
        .map(|(index, id)| (id.clone(), format!("{:016X}", step * (index as u64 + 1))))
        .collect()
}

pub fn apply_navigation_move(body: &mut Value, change: &NavigationMove) {
    if !change.valid() {
        return;
    }
    if change.reset {
        if let Some(realm) = body
            .get_mut(FIELD)
            .and_then(|v| v.get_mut("realms"))
            .and_then(|v| v.get_mut(&change.realm))
            .and_then(Value::as_object_mut)
        {
            realm.remove(change.kind.key());
        }
        return;
    }
    let mut ranks = RealmNavigation::read(body, &change.realm).ranks(change.kind);
    let mut ids = navigation_order(&ranks);
    for id in &change.visible {
        if !ids.contains(id) {
            ids.push(id.clone());
        }
    }
    ids.retain(|id| id != &change.moved);
    let Some(index) = ids.iter().position(|id| id == &change.target) else {
        return;
    };
    ids.insert(index + usize::from(change.after), change.moved.clone());
    // Cross-device ordering uses canonical stable rank strings (§6). A whole
    // register CAS serializes devices, and the moved item's rank is calculated
    // against that latest value. Rebalance only when an interval is exhausted
    // or newly visible items have no private rank yet.
    if ids.iter().any(|id| !ranks.contains_key(id)) {
        ranks = rebalance_ranks(&ids);
    } else {
        let moved = ids.iter().position(|id| id == &change.moved).unwrap_or(0);
        let previous = moved
            .checked_sub(1)
            .map(|index| ranks[&ids[index]].as_str());
        let next = ids.get(moved + 1).map(|id| ranks[id].as_str());
        match arkret_sdk::rank_between(previous, next) {
            Ok(rank) => {
                ranks.insert(change.moved.clone(), rank);
            }
            Err(_) => ranks = rebalance_ranks(&ids),
        }
    }
    if !body.is_object() {
        *body = json!({});
    }
    // Retain unrelated clients' fields, other Realms and the other content kind.
    if !body.get(FIELD).is_some_and(Value::is_object) {
        body[FIELD] = json!({});
    }
    body[FIELD]["version"] = json!(1);
    if !body[FIELD].get("realms").is_some_and(Value::is_object) {
        body[FIELD]["realms"] = json!({});
    }
    if !body[FIELD]["realms"]
        .get(&change.realm)
        .is_some_and(Value::is_object)
    {
        body[FIELD]["realms"][&change.realm] = json!({});
    }
    body[FIELD]["realms"][&change.realm][change.kind.key()] = json!(ranks);
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Cache {
    revision: u64,
    accepted: Value,
    pending: Vec<NavigationMove>,
}
fn cache(store: &crate::state::LocalStateStore) -> Cache {
    store
        .load_plain_local_data(LOCAL_CACHE)
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default()
}
fn save(store: &mut crate::state::LocalStateStore, value: &Cache) {
    if let Ok(value) = serde_json::to_string(value) {
        store.save_plain_local_data(LOCAL_CACHE, value);
    }
}
pub fn effective_navigation_order(
    store: &crate::state::LocalStateStore,
    realm: &str,
    kind: NavigationKind,
) -> Vec<String> {
    let mut value = cache(store);
    for change in &value.pending {
        apply_navigation_move(&mut value.accepted, change);
    }
    navigation_order(&RealmNavigation::read(&value.accepted, realm).ranks(kind))
}
pub fn queue_navigation_move(store: &mut crate::state::LocalStateStore, change: NavigationMove) {
    if !change.valid() {
        return;
    }
    let mut value = cache(store);
    value.pending.push(change);
    save(store, &value);
}
pub fn pending_navigation_move(store: &crate::state::LocalStateStore) -> Option<NavigationMove> {
    cache(store).pending.into_iter().next()
}
/// Install only a newer accepted register revision; an in-flight local move is
/// overlaid until its own acknowledgement, so subscribe replay cannot undo it.
pub fn install_navigation_preferences(
    store: &mut crate::state::LocalStateStore,
    body: &Value,
    revision: u64,
) {
    let mut value = cache(store);
    if revision <= value.revision {
        return;
    }
    value.revision = revision;
    value.accepted = json!({ FIELD: body.get(FIELD).cloned().unwrap_or(Value::Null) });
    save(store, &value);
}
pub fn acknowledge_navigation_move(store: &mut crate::state::LocalStateStore, id: &str) {
    let mut value = cache(store);
    value.pending.retain(|change| change.id != id);
    save(store, &value);
}

#[cfg(test)]
mod tests {
    use super::*;
    const REALM: &str = "ak:realm:AZQnaSleDidYaYIvfwYy3au5gnd_DSinxyUHEl7ewtxk";
    fn ids(prefix: &str) -> Vec<String> {
        [1_u8, 2, 3]
            .iter()
            .map(|byte| {
                let event = arkret_sdk::EventId::from_digest(
                    arkret_sdk::canonical::DigestSuite::Sha256,
                    [*byte; 32],
                );
                format!(
                    "{prefix}{}",
                    event.as_str().strip_prefix("ak:event:").unwrap()
                )
            })
            .collect()
    }
    fn change(kind: NavigationKind) -> NavigationMove {
        let visible = ids(if kind == NavigationKind::Boards {
            "ak:space:"
        } else {
            "ak:strand:"
        });
        NavigationMove {
            id: "move-1".into(),
            realm: REALM.into(),
            kind,
            moved: visible[2].clone(),
            target: visible[0].clone(),
            after: false,
            visible,
            reset: false,
        }
    }
    #[test]
    fn navigation_filters_wrong_id_families_and_invalid_rank_entries_individually() {
        let board = change(NavigationKind::Boards);
        let chat = change(NavigationKind::Chats);
        let mut body = json!({});
        apply_navigation_move(&mut body, &board);
        let entries = &mut body[FIELD]["realms"][REALM]["boards"];
        entries[&chat.moved] = json!("A");
        entries[&board.target] = json!("!");
        let ranks = RealmNavigation::read(&body, REALM).ranks(NavigationKind::Boards);
        assert!(ranks.contains_key(&board.moved));
        assert!(!ranks.contains_key(&board.target));
        assert!(!ranks.contains_key(&chat.moved));
        body[FIELD]["version"] = json!(2);
        assert!(RealmNavigation::read(&body, REALM).boards.is_empty());
    }

    #[test]
    fn navigation_cas_patch_preserves_other_preferences_and_content_kinds() {
        let mut body = json!({"theme":"night", "language":"en", "other_client":{"x":true}});
        let boards = change(NavigationKind::Boards);
        let chats = change(NavigationKind::Chats);
        apply_navigation_move(&mut body, &boards);
        apply_navigation_move(&mut body, &chats);
        assert_eq!(
            navigation_order(&RealmNavigation::read(&body, REALM).ranks(NavigationKind::Boards))[0],
            boards.moved
        );
        assert_eq!(
            navigation_order(&RealmNavigation::read(&body, REALM).ranks(NavigationKind::Chats))[0],
            chats.moved
        );
        assert_eq!(body["other_client"]["x"], true);
        assert_eq!(body["language"], "en");
        let previous = RealmNavigation::read(&body, REALM).ranks(NavigationKind::Boards);
        let mut next = boards.clone();
        next.moved = boards.visible[0].clone();
        next.target = boards.visible[1].clone();
        next.after = true;
        apply_navigation_move(&mut body, &next);
        let ranks = RealmNavigation::read(&body, REALM).ranks(NavigationKind::Boards);
        assert_ne!(ranks[&next.moved], previous[&next.moved]);
        assert_eq!(ranks[&next.target], previous[&next.target]);
        assert!(ranks.values().all(|rank| !rank.is_empty()
            && rank.len() <= 128
            && rank.bytes().all(|byte| byte.is_ascii_alphanumeric())));
        let mut reset = chats.clone();
        reset.reset = true;
        apply_navigation_move(&mut body, &reset);
        assert!(
            navigation_order(&RealmNavigation::read(&body, REALM).ranks(NavigationKind::Chats))
                .is_empty()
        );
        assert_eq!(
            navigation_order(&RealmNavigation::read(&body, REALM).ranks(NavigationKind::Boards))[0],
            boards.moved
        );
    }
    #[test]
    fn pending_move_survives_replay_reload_and_an_older_acknowledgement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("navigation.json");
        let mut store = crate::state::LocalStateStore::with_path(path.clone());
        let first = change(NavigationKind::Chats);
        queue_navigation_move(&mut store, first.clone());
        let mut accepted = json!({});
        apply_navigation_move(&mut accepted, &first);
        let mut next = first.clone();
        next.id = "move-2".into();
        next.moved = first.visible[1].clone();
        next.target = first.moved.clone();
        queue_navigation_move(&mut store, next.clone());
        install_navigation_preferences(&mut store, &accepted, 2);
        acknowledge_navigation_move(&mut store, &first.id);
        install_navigation_preferences(&mut store, &json!({}), 1);
        assert_eq!(
            effective_navigation_order(&store, REALM, NavigationKind::Chats)[0],
            next.moved
        );
        drop(store);
        let reopened = crate::state::LocalStateStore::with_path(path);
        assert_eq!(
            effective_navigation_order(&reopened, REALM, NavigationKind::Chats)[0],
            next.moved
        );
        assert_eq!(pending_navigation_move(&reopened).unwrap().id, next.id);
    }
}
