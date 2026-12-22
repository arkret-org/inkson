//! Actor-private personal blocklist (`ak.account.blocklist`) helpers.
//!
//! The persisted and in-memory entries are the SDK contract types themselves.
//! UI-only target choices are represented by [`BlocklistUiTargetKind`], which
//! is deliberately not serializable and therefore cannot become a parallel
//! wire model.

use arkret_models_collaboration::objects::productivity::{
    AccountBlocklistActorTarget, AccountBlocklistActorTargetKind, AccountBlocklistEntry,
    AccountBlocklistMode, AccountBlocklistSurface, AccountBlocklistTarget, AccountBlocklistValue,
    AccountBlocklistValueTarget, AccountBlocklistValueTargetKind,
};
use serde_json::Value;

/// UI projection for selecting a target variant. This enum is never
/// serialized; the SDK's closed [`AccountBlocklistTarget`] is the only stored
/// and wire representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlocklistUiTargetKind {
    Actor,
    Domain,
}

impl BlocklistUiTargetKind {
    pub const ALL: [Self; 2] = [Self::Actor, Self::Domain];

    pub const fn ui_value(self) -> &'static str {
        match self {
            Self::Actor => "actor",
            Self::Domain => "domain",
        }
    }

    pub fn from_ui_value(value: &str) -> Option<Self> {
        match value {
            "actor" => Some(Self::Actor),
            "domain" => Some(Self::Domain),
            _ => None,
        }
    }
}

pub const DEFAULT_BLOCKLIST_APPLIES_TO: [AccountBlocklistSurface; 9] = [
    AccountBlocklistSurface::Messages,
    AccountBlocklistSurface::Mentions,
    AccountBlocklistSurface::Dm,
    AccountBlocklistSurface::Calls,
    AccountBlocklistSurface::Contacts,
    AccountBlocklistSurface::Applets,
    AccountBlocklistSurface::Presence,
    AccountBlocklistSurface::Notifications,
    AccountBlocklistSurface::Directory,
];

/// The protocol's closed per-revision bound. Enforce it before staging a local
/// edit as well as when decoding a remote payload, so an offline client cannot
/// grow a value that can never pass the canonical validator.
pub const MAX_BLOCKLIST_ENTRIES: usize = 4096;

pub const fn blocklist_surface_label(surface: AccountBlocklistSurface) -> &'static str {
    match surface {
        AccountBlocklistSurface::Messages => "messages",
        AccountBlocklistSurface::Mentions => "mentions",
        AccountBlocklistSurface::Dm => "dm",
        AccountBlocklistSurface::Calls => "calls",
        AccountBlocklistSurface::Contacts => "contacts",
        AccountBlocklistSurface::Applets => "applets",
        AccountBlocklistSurface::Presence => "presence",
        AccountBlocklistSurface::Notifications => "notifications",
        AccountBlocklistSurface::Directory => "directory",
    }
}

pub fn normalize_blocklist_value(kind: BlocklistUiTargetKind, value: &str) -> String {
    let trimmed = value.trim();
    if kind == BlocklistUiTargetKind::Actor {
        return trimmed.to_owned();
    }
    let mut value = trimmed
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_start_matches('@');
    value = value.split('/').next().unwrap_or(value);
    value.trim_end_matches('.').to_ascii_lowercase()
}

fn target_from_ui(
    kind: BlocklistUiTargetKind,
    value: &str,
) -> Result<AccountBlocklistTarget, String> {
    let value = normalize_blocklist_value(kind, value);
    match kind {
        BlocklistUiTargetKind::Actor => {
            Ok(AccountBlocklistTarget::Actor(AccountBlocklistActorTarget {
                kind: AccountBlocklistActorTargetKind::Actor,
                actor_id: serde_json::from_str::<arkret_sdk::ActorId>(&value)
                    .map_err(|error| error.to_string())?,
            }))
        }
        BlocklistUiTargetKind::Domain => {
            Ok(AccountBlocklistTarget::Value(AccountBlocklistValueTarget {
                kind: AccountBlocklistValueTargetKind::Domain,
                value: arkret_sdk::NonEmptyString::new(value).map_err(|error| error.to_string())?,
            }))
        }
    }
}

pub fn blocklist_target_kind_label(target: &AccountBlocklistTarget) -> &'static str {
    match target {
        AccountBlocklistTarget::Actor(_) => "actor",
        AccountBlocklistTarget::DeviceId(_)
        | AccountBlocklistTarget::DeviceVerificationMethod(_) => "device",
        AccountBlocklistTarget::Applet(_) => "applet",
        AccountBlocklistTarget::Value(target) => match target.kind {
            AccountBlocklistValueTargetKind::Handle => "handle",
            AccountBlocklistValueTargetKind::Domain => "domain",
            AccountBlocklistValueTargetKind::Keyword => "keyword",
        },
    }
}

pub fn blocklist_target_value(target: &AccountBlocklistTarget) -> String {
    match target {
        AccountBlocklistTarget::Actor(target) => target.actor_id.to_string(),
        AccountBlocklistTarget::DeviceId(target) => target.object_ref.to_string(),
        AccountBlocklistTarget::DeviceVerificationMethod(target) => target.value.to_string(),
        AccountBlocklistTarget::Applet(target) => target.object_ref.to_string(),
        AccountBlocklistTarget::Value(target) => target.value.to_string(),
    }
}

pub fn target_is_actor(target: &AccountBlocklistTarget) -> bool {
    matches!(
        target,
        AccountBlocklistTarget::Actor(AccountBlocklistActorTarget {
            kind: AccountBlocklistActorTargetKind::Actor,
            ..
        })
    )
}

fn derive_entry_id(
    target: &AccountBlocklistTarget,
    created_at: arkret_canonical::Timestamp,
) -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    serde_json::to_vec(target)
        .unwrap_or_default()
        .hash(&mut hasher);
    created_at.as_nanosecond().hash(&mut hasher);
    format!("ak:block:{:016x}", hasher.finish())
}

pub fn new_blocklist_entry(
    kind: BlocklistUiTargetKind,
    value: &str,
    reason_code: Option<String>,
    applies_to: Vec<AccountBlocklistSurface>,
    expires_at: Option<arkret_canonical::Timestamp>,
    created_at: arkret_canonical::Timestamp,
) -> Result<AccountBlocklistEntry, String> {
    let target = target_from_ui(kind, value)?;
    let reason_code = reason_code
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .map(arkret_sdk::NonEmptyString::new)
        .transpose()
        .map_err(|error| error.to_string())?;
    let applies_to = if applies_to.is_empty() {
        DEFAULT_BLOCKLIST_APPLIES_TO.to_vec()
    } else {
        applies_to
    };
    let entry_id = arkret_sdk::NonEmptyString::new(derive_entry_id(&target, created_at))
        .map_err(|error| error.to_string())?;
    let entry = AccountBlocklistEntry {
        entry_id: Some(entry_id),
        target,
        mode: AccountBlocklistMode::Block,
        applies_to,
        reason_code,
        expires_at,
        created_at,
    };
    entry.validate().map_err(|error| error.to_string())?;
    Ok(entry)
}

/// The exact actor set used by the timeline and its automatic receipt selector.
/// Retained canonical content is never mutated by this holder-private view.
pub fn blocked_message_actor_ids(
    entries: &[AccountBlocklistEntry],
) -> std::collections::BTreeSet<String> {
    entries
        .iter()
        .filter(|entry| hides_actor_messages(entry))
        .filter_map(|entry| {
            if let AccountBlocklistTarget::Actor(target) = &entry.target {
                Some(target.actor_id.to_string())
            } else {
                None
            }
        })
        .collect()
}

pub fn message_actor_is_blocked(
    actor: &arkret_sdk::ActorId,
    blocked: &std::collections::BTreeSet<String>,
) -> bool {
    blocked.contains(&actor.to_string())
}

/// Reject a new call invitation only at the holder's private product surface.
pub fn blocks_call_invite(list: &[AccountBlocklistEntry], actor: &arkret_sdk::ActorId) -> bool {
    let now = arkret_canonical::Timestamp::now();
    list.iter().any(|entry| {
        entry.mode == AccountBlocklistMode::Block
            && entry.applies_to.contains(&AccountBlocklistSurface::Calls)
            && !entry.expires_at.is_some_and(|expiry| expiry <= now)
            && matches!(&entry.target, AccountBlocklistTarget::Actor(target) if target.actor_id == *actor)
    })
}

/// A holder-private Contact rule hides the request from the default inbox.
/// `mute` still leaves the request visible; it only suppresses attention.
pub fn hides_contact_request(list: &[AccountBlocklistEntry], actor: &arkret_sdk::ActorId) -> bool {
    actor_entries_filter_surface(
        list,
        &actor.to_string(),
        AccountBlocklistSurface::Contacts,
        false,
    )
}

pub fn suppresses_contact_attention(
    list: &[AccountBlocklistEntry],
    actor: &arkret_sdk::ActorId,
) -> bool {
    actor_entries_filter_surface(
        list,
        &actor.to_string(),
        AccountBlocklistSurface::Contacts,
        true,
    )
}

pub fn is_blocked(list: &[AccountBlocklistEntry], actor_id: &str) -> bool {
    actor_entries_filter_surface(list, actor_id, AccountBlocklistSurface::Messages, false)
}

/// Only verified inputs from the admitted Signal and accepted inline identity
/// claim may match. No name, affiliation or opaque identity-core expansion.
pub(crate) fn hides_typing(
    list: &[AccountBlocklistEntry],
    signal: &crate::runtime::projection::AdmittedSignal,
    verified_handles: &[arkret_sdk::Handle],
    now: arkret_canonical::Timestamp,
) -> bool {
    let method = &signal.signer_verification_method;
    // The caller received this exact method from the authenticated per-frame
    // accepted key binding and verified its producer proof. This is not DID
    // discovery or a conversion from a bare core identifier.
    let did_domain = method
        .as_str()
        .split_once('#')
        .and_then(|(did, _)| did.parse::<arkret_sdk::Did>().ok())
        .and_then(|did| match did.method() {
            "web" => arkret_models_identity::did_web_document_url(&did)
                .ok()
                .and_then(|url| url::Url::parse(&url).ok())
                .and_then(|url| url.host_str().map(str::to_owned)),
            // A webvh core binds the SCID, not this URL's host. A signer
            // method alone supplies no verified domain-successor binding.
            "webvh" => None,
            _ => None,
        });
    let handles = verified_handles
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let direct = signal.product_authority.as_ref().is_some_and(|material| {
        let arkret_models_collaboration::SignalProductAuthority::Realm(material) =
            material.as_ref()
        else {
            return false;
        };
        material
            .profile_actions
            .iter()
            .any(|action| action == arkret_sdk::CapabilityActionId::TYPING_BROADCAST)
    });
    list.iter().any(|entry| {
        if !(entry
            .applies_to
            .contains(&AccountBlocklistSurface::Messages)
            || direct && entry.applies_to.contains(&AccountBlocklistSurface::Dm))
            || !matches!(
                entry.mode,
                AccountBlocklistMode::Block | AccountBlocklistMode::Hide
            )
            || entry.expires_at.is_some_and(|expiry| expiry <= now)
        {
            return false;
        }
        match &entry.target {
            AccountBlocklistTarget::Actor(target) => target.actor_id == *signal.actor_id(),
            AccountBlocklistTarget::DeviceId(target) => matches!(signal.sender_endpoint(),
                arkret_sdk::SignalSequenceEndpoint::AccountDevice { device_id }
                if device_id == &target.object_ref),
            AccountBlocklistTarget::DeviceVerificationMethod(target) => target.value == *method,
            AccountBlocklistTarget::Value(target) => match target.kind {
                AccountBlocklistValueTargetKind::Handle => {
                    handles.iter().any(|handle| handle == target.value.as_str())
                }
                AccountBlocklistValueTargetKind::Domain => {
                    did_domain.as_deref() == Some(target.value.as_str())
                        || handles.iter().any(|handle| {
                            handle.split_once(':').map(|(_, domain)| domain)
                                == Some(target.value.as_str())
                        })
                }
                AccountBlocklistValueTargetKind::Keyword => false,
            },
            AccountBlocklistTarget::Applet(_) => false,
        }
    })
}

pub(crate) fn suppresses_keyword(
    list: &[AccountBlocklistEntry],
    body: &str,
    surfaces: &[AccountBlocklistSurface],
) -> bool {
    let now = arkret_canonical::Timestamp::now();
    list.iter().any(|entry| {
        matches!(&entry.target, AccountBlocklistTarget::Value(target)
            if target.kind == AccountBlocklistValueTargetKind::Keyword
            && arkret_push::contains_keyword(body, &[target.value.as_str().to_owned()]))
            && surfaces
                .iter()
                .any(|surface| entry_filters_surface(entry, *surface, true, now))
    })
}

pub fn suppresses_notifications(
    list: &[AccountBlocklistEntry],
    actor_id: &str,
    related_surfaces: &[AccountBlocklistSurface],
) -> bool {
    let Ok(actor) = serde_json::from_str::<arkret_sdk::ActorId>(actor_id) else {
        return false;
    };
    notification_actor_filter(list, Some(&actor), related_surfaces) == Some(true)
}

pub fn hides_actor_messages(entry: &AccountBlocklistEntry) -> bool {
    entry_filters_surface(
        entry,
        AccountBlocklistSurface::Messages,
        false,
        arkret_canonical::Timestamp::now(),
    )
}

/// None means at least one active actor rule needs a verified sender.
pub(crate) fn notification_actor_filter(
    list: &[AccountBlocklistEntry],
    sender: Option<&arkret_sdk::ActorId>,
    surfaces: &[AccountBlocklistSurface],
) -> Option<bool> {
    let now = arkret_canonical::Timestamp::now();
    for entry in list {
        let AccountBlocklistTarget::Actor(target) = &entry.target else {
            continue;
        };
        if surfaces
            .iter()
            .any(|surface| entry_filters_surface(entry, *surface, true, now))
            && sender? == &target.actor_id
        {
            return Some(true);
        }
    }
    Some(false)
}

fn actor_entries_filter_surface(
    list: &[AccountBlocklistEntry],
    actor_id: &str,
    surface: AccountBlocklistSurface,
    include_mute: bool,
) -> bool {
    let Ok(needle) = serde_json::from_str::<arkret_sdk::ActorId>(actor_id) else {
        return false;
    };
    let now = arkret_canonical::Timestamp::now();
    list.iter().any(|entry| {
        matches!(&entry.target, AccountBlocklistTarget::Actor(target)
            if target.actor_id == needle)
            && entry_filters_surface(entry, surface, include_mute, now)
    })
}

fn entry_filters_surface(
    entry: &AccountBlocklistEntry,
    surface: AccountBlocklistSurface,
    include_mute: bool,
    now: arkret_canonical::Timestamp,
) -> bool {
    if !target_is_actor(&entry.target)
        || !entry.applies_to.contains(&surface)
        || entry.expires_at.is_some_and(|expires_at| expires_at <= now)
    {
        return false;
    }
    matches!(
        entry.mode,
        AccountBlocklistMode::Block | AccountBlocklistMode::Hide
    ) || include_mute && entry.mode == AccountBlocklistMode::Mute
}

pub fn block_user_in(
    list: &mut Vec<AccountBlocklistEntry>,
    actor_id: &str,
    reason_code: Option<String>,
    created_at: arkret_canonical::Timestamp,
) -> bool {
    block_target_in(
        list,
        BlocklistUiTargetKind::Actor,
        actor_id,
        reason_code,
        DEFAULT_BLOCKLIST_APPLIES_TO.to_vec(),
        None,
        created_at,
    )
}

pub fn block_target_in(
    list: &mut Vec<AccountBlocklistEntry>,
    kind: BlocklistUiTargetKind,
    value: &str,
    reason_code: Option<String>,
    applies_to: Vec<AccountBlocklistSurface>,
    expires_at: Option<arkret_canonical::Timestamp>,
    created_at: arkret_canonical::Timestamp,
) -> bool {
    let Ok(entry) =
        new_blocklist_entry(kind, value, reason_code, applies_to, expires_at, created_at)
    else {
        return false;
    };
    if list
        .iter()
        .any(|candidate| candidate.target == entry.target)
    {
        return false;
    }
    if list.len() >= MAX_BLOCKLIST_ENTRIES {
        return false;
    }
    list.push(entry);
    true
}

/// Whether an accepted full-list revision carries the product's durable
/// "block DM" intent for this exact ActorId. Hide/mute and blocks that do not
/// cover the DM surface must never revoke Contact authority.
pub fn requires_contact_tombstone(
    list: &[AccountBlocklistEntry],
    actor_id: &str,
    now: arkret_canonical::Timestamp,
) -> bool {
    let Ok(needle) = serde_json::from_str::<arkret_sdk::ActorId>(actor_id) else {
        return false;
    };
    list.iter().any(|entry| {
        matches!(&entry.target, AccountBlocklistTarget::Actor(target)
            if target.actor_id == needle)
            && entry.mode == AccountBlocklistMode::Block
            && entry.applies_to.contains(&AccountBlocklistSurface::Dm)
            && entry.expires_at.is_none_or(|expires_at| expires_at > now)
    })
}

pub fn unblock_user_in(list: &mut Vec<AccountBlocklistEntry>, actor_id: &str) -> bool {
    let Ok(needle) = serde_json::from_str::<arkret_sdk::ActorId>(actor_id) else {
        return false;
    };
    let before = list.len();
    list.retain(|entry| {
        !matches!(&entry.target, AccountBlocklistTarget::Actor(target)
            if target.actor_id == needle)
    });
    list.len() != before
}

pub fn unblock_target_in(
    list: &mut Vec<AccountBlocklistEntry>,
    target: &AccountBlocklistTarget,
) -> bool {
    let before = list.len();
    list.retain(|entry| entry.target != *target);
    list.len() != before
}

/// Build the canonical blocklist payload for the next Account Data CAS write.
///
/// The value carries no revision: the only counter is the enclosing
/// `ak.account_data.set.expected_server_revision` CAS.
pub fn build_blocklist_account_data_body(
    entries: &[AccountBlocklistEntry],
) -> Result<Value, String> {
    let payload = AccountBlocklistValue {
        entries: entries.to_vec(),
        updated_at: Some(arkret_canonical::Timestamp::now()),
    };
    payload.validate().map_err(|error| error.to_string())?;
    serde_json::to_value(payload).map_err(|error| error.to_string())
}

#[cfg(test)]
/// Decode the SDK value and validate the closed shape itself.
pub fn blocklist_entries_from_account_data(
    value: &Value,
) -> Result<Vec<AccountBlocklistEntry>, String> {
    Ok(blocklist_payload_from_account_data(value)?.entries)
}

/// Decode and validate the complete blocklist value. Its revision is the
/// enclosing Account Data row revision.
pub fn blocklist_payload_from_account_data(value: &Value) -> Result<AccountBlocklistValue, String> {
    let payload: AccountBlocklistValue =
        serde_json::from_value(value.clone()).map_err(|error| error.to_string())?;
    payload.validate().map_err(|error| error.to_string())?;
    Ok(payload)
}
