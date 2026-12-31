//! Shared projection helpers for message, notification and kanban consumers.

mod decrypt;
pub(crate) use decrypt::{
    try_local_mls_decrypt_from_verified_original,
    try_local_mls_decrypt_from_verified_original_with_secure_store,
};
pub(crate) mod notifications;

#[cfg(test)]
mod tests;

// Message / kanban raw-operation extraction (moved from the chat / kanban
// view models; see `message_ops` / `kanban_ops`).
pub(crate) mod kanban_ops;
pub(crate) mod message_ops;
pub(crate) mod moderation_ops;
