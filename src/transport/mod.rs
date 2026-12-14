pub mod account;
pub(crate) mod account_security;
pub(crate) mod agent_interaction;
pub mod auth;
mod blob;
mod contacts;
pub(crate) use contacts::DEFAULT_CONTACT_SCOPE_NAMES;
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) use contacts::pending::SECRET_KEY as CONTACT_PENDING_COMMIT_SECRET_KEY;
pub(crate) use contacts::pending::resume_pending_contact;
mod context;
pub(crate) mod delivery_status;
pub mod directory;
mod endpoints;
mod invite;
pub(crate) mod invite_join;
pub(crate) mod key_backup;
pub mod keys;
pub(crate) mod management_review;
pub mod media;
pub mod own_station_results;
pub(crate) mod realm_invite_link;
pub mod realm_read;
pub mod realm_write;
pub(crate) mod strand_watch;
pub mod websocket;
pub mod websocket_rail;

pub use blob::BlobEndpoints;
pub use context::{RequestContext, TransportClient};
pub use endpoints::EndpointClients;
pub use invite::InviteeResolution;
pub use media::MediaEndpoints;

#[cfg(test)]
mod tests;
