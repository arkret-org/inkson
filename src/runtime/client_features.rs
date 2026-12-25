//! Thin runtime facades over `garth` client features for authorized search,
//! Synthesis realtime collaboration, and offline portable archives.
//!
//! No state machines or validation rules are duplicated here; Inkson views
//! consume the `garth` types and entrypoints directly.

pub use garth::authorized_search::{
    AUTHORIZED_SEARCH_CAPABILITY, AUTHORIZED_SEARCH_OPERATION, AuthorizedSearchError,
    AuthorizedSearchTransport, SearchRouteDecision, SearchRoutingContext, authorized_search_path,
    decide_search_route, execute_authorized_search, verify_search_match, verify_search_response,
};
pub use garth::portable_archive::{
    PortableArchiveError, SpaceReconstructionDraft, StrandReconstructionDraft, SuccessorRealmDraft,
    VerifiedArchiveSummary, build_portable_export_archive, build_successor_realm_draft,
    import_and_verify_archive, make_local_decrypted_view,
};
pub use garth::synthesis_collab::{
    DEFAULT_CHECKPOINT_THRESHOLD_UPDATES, SynthesisCollabCheckpointDraft, SynthesisCollabError,
    SynthesisCollabSession, SynthesisCollabSessionKey, SynthesisSignalOutcome,
};
