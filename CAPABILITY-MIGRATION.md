# Authority-commit client capability migration

Inkson remains the cross-platform Arkret product client. Passing compilation
with a protocol-only shell is not an acceptable migration result, so this file
tracks capabilities, not error counts: every row names the implementation path
the capability now runs through and the behavior test that proves it.

## The seam that changed

The client used to author Events that carried their own ordering and
pre-state: an actor sequence, an HLC, a Seal basis, preconditions over
protocol-level Cells, CBS execution planes, and a Realm-global sync cursor. All
of that is gone. A producer now signs an immutable Event and hands it to the
Realm's **current governance Station**, which answers with an authority-signed
`RealmCommit`.

| Concern | Before | Now |
| --- | --- | --- |
| Submission DTO | `EventInitialSubmission` (+ lease, Control Proposal Ack, CBS proof bundles, submit context) | `arkret_wire::EventCommitSubmission { event }` inside `AuthoritySubmitRequestBody::Event` |
| Submission result | `EventsSubmitOutcome { status, accepted[], duplicate[], rejections[], cursor, ingress_receipts[] }` | `AuthoritySubmitResponseBody::{Accepted{status, commit}, Rejected{status, reason_code}}` |
| Ordering | producer `actor_seq` + `hlc` + `prev_refs` | `RealmCommit { stream_ref, stream_position, previous_commit_ref }`, one commit per Event |
| Streams | one Realm-global cursor | independent `CommitStreamRef::{Realm, Sidecar}` streams, each with its own position |
| Catch-up | `ak.self.events.read.query` pages | `StreamScanRequestBody{realm_id, stream_ref, after_position, limit}` → `StreamScanResponseBody{commits, truncated}` |
| Current state | `ak:cell:*` current results | `RealmStateSnapshot.current_state_entries` — `CurrentState` keyed by `CurrentSelector` with a `CurrentRevision{commit_id, stream_position}` |
| Realm authority | `ak.component.realm.authority_root.v1` cell + controller epoch | `RealmAuthorityBundle` (genesis + double-signed handoff chain + nonce-bound current assertion); `IssuerAuthorityRef::RealmAuthority{realm_id, governance_station_id, authority_generation, basis}` |
| "Is this scope encrypted?" | create-locked `encryption_profile` + encryption floor | the scope has an accepted `ak.mls.genesis` (`CurrentSelector::MlsGroup{scope_ref}` → `MlsGroupValue`) — plaintext before, irreversibly RFC 9420 after |
| MLS Welcome | `ak.mls.welcome` Event | `MlsWelcomeDelivery` (`ak:mls_welcome_delivery:<uuidv7>`), producer-signed, delivered inside `MlsCommitSubmission` |
| MLS commit | Proposal Events + Commit Event + Welcome Events, staged | `MlsCommitSubmission { commit_event, welcomes[], idempotency_key }`, one atomic submission; staged state installs on Accepted without waiting for recipient ACK |
| Recovery completion | Seal-chained PCR successor | two different commits at positions n and n+1 of the same PCR Realm stream, judged by `garth::validate_recovery_commit_boundary` |
| Local outbound queue | `garth::outbound` engine with post-accept hooks and a generation fence | `garth::OutboundEngine` over `crate::outbound_store::InksonOutboundStore`, with the fence and the post-accept work hosted in inkson |

## Client-side design decisions taken by this migration

1. **No Realm-global order anywhere.** Durable cursors are keyed by
   `arkret_wire::CommitStreamRef`. `AccountSyncStep::stream_heads()` is the only
   place a sync frame is turned into positions, and it returns one position per
   independent stream.
2. **Authoring is final.** With no actor sequence, HLC or precondition, the
   `event_id` derived at authoring time is the id that reaches the wire. The
   durable queue stores a frozen `AuthoritySubmitRequestBody`; there is no re-author
   path and therefore no "queued id vs. accepted id" divergence.
3. **Holder-local handles never reach the wire.** `Event` has no `unsigned`
   member any more, so the optimistic-UI alias (`local_operation_id`,
   `local_target_ref`) lives on `crate::operation::LocalOperation` and in the
   durable outbound record, and the projection re-keys an optimistic row to the
   commit's `event_ref` when the commit lands.
4. **Fail closed on authority.** A Realm whose current governance Station cannot
   be authenticated from a fresh, nonce-bound `RealmAuthorityBundle` is not
   written to at all.
5. **Deleted protocol concepts are deleted, not emulated.** No compatibility
   alias, no local re-declaration of a removed wire type, no empty
   implementation. Where a still-normative spec surface has no SDK type, the
   call site keeps failing to compile and is listed under
   "Blocked by an SDK gap" below rather than being papered over.

## Product and platform capabilities

| Capability | Implementation | Behavior tests |
| --- | --- | --- |
| Desktop and web Glory/Sapid shells, mobile host-bridge stubs, routing, navigation, i18n | `src/presentation/`, `src/app/`, `src/routes.rs`, `src/views/mod.rs`, `src/i18n/{en,zh}.rs` | `src/app/shell_model/tests.rs`, `src/i18n/tests.rs`, `tests/i18n_dictionaries.rs`, `tests/ui_text_gate.rs`, `tests/e2e/viewport.spec.ts` |
| Login, session refresh, DPoP, onboarding, device pairing, account handoff | `src/views/login/`, `src/identity/account_auth/`, `src/identity/session_refresh.rs`, `src/views/onboarding/`, `garth::session`, `garth::account_handoff` | `src/views/login/tests.rs`, `src/views/onboarding/tests.rs`, `tests/dev_token_guard.rs`, `tests/e2e/inkson.strands.auth-session.spec.ts` |
| SecureKeyStore backends, IndexedDB / native persistence | `src/secure_key_store/`, `src/state/`, `src/browser_storage.rs` | `src/secure_key_store/tests.rs`, `tests/wasm_indexed_db_capacity.rs`, `tests/wasm_current_index.rs` |
| Durable outbound queue (offline send, retry, cancel) | `src/outbound_store.rs` (`InksonOutboundStore`: native atomic file replace + wasm IndexedDB secure tier) driving `garth::OutboundEngine` | `src/outbound_store.rs` inline tests (secure-store round trip, >5 MB queue, refused write reported, native atomic file replace, IndexedDB-only key classification, lane separation) |
| Event authoring | `src/operation/` (`TypedOperationBuilder` → `arkret_sdk::TypedEventDraft` → `EventIntent`), `src/event_builders.rs`, `src/operation/ak_ops/` | `src/operation/tests.rs`, `src/operation/ak_ops/capability.rs` inline tests (grant binds the committed Realm-authority decision, a later generation yields a different issuer ref) |
| Event signing | `src/event_signer.rs` (`InksonPayloadSignerAdapter`, single `SignerEvidenceRef` family) | `src/event_signer.rs` inline tests (real JWS proof, notary JWS binds the frozen descriptor kid) |
| Realm creation / bootstrap unit | `src/event_builders.rs::build_realm_bootstrap_steps_for_station` — `ak.realm.create` naming the initial governance Station, join rule, history access and discoverability, plus the closed facet whitelist | `src/transport/tests/envelopes_payloads.rs` |
| Capability grants | `src/operation/ak_ops/capability.rs` with `IssuerRealmAuthorityBasis::from_verified_bundle` | inline tests above |
| Consent | `src/operation/ak_ops/consent.rs::consent_replace` (`ConsentReplacePayload { peer, expected_current, permissions }`), `src/transport/account.rs` reads one complete exact-peer set through SDK `ConsentCurrentReadAuthority` verification and queues the holder-root-signed replacement; the editor preserves the full permission originals and requires confirmation of the complete diff | `src/views/settings/consent.rs` preservation tests, `src/transport/own_station_results.rs` authority tests, `src/event_submit/tests.rs` original pending replacement recovery test; current execution evidence is recorded separately |
| MLS Welcome admission and durable consume | `src/mls/runtime/artifact_consumer.rs` over SDK accepted originals and `garth::mls::verify_welcome_claim`; `src/mls/welcome_delivery.rs` reads the endpoint inbox | runtime tests reject other Device/Station endpoints, require the exact installed group and epoch, and preserve the durable consume command across cancellation and restart; Welcome inbox tests cover closed parsing, journalling and dedup hints |
| Current-state projection | `src/current_projection.rs` over `CurrentState` / `CurrentSelector`, incl. `scope_has_accepted_mls_genesis` | `src/state/tests/projections.rs` |
| Chat, Direct Conversation, reactions, polls, read receipts, mentions | `src/views/chat/`, `src/messaging/`, `src/state/direct_conversation.rs` | `src/views/chat/tests/`, `tests/e2e/inkson.strands.chat-discussion.spec.ts` |
| Realm, Space, Strand, Kanban, calendar | `src/realm_tree.rs`, `src/views/kanban/`, `src/calendar.rs` | `src/views/kanban/tests/`, `tests/e2e/inkson.strands.kanban.spec.ts` |
| Media / WebRTC (SFrame RFC 9420 exporter), push | `src/media/`, `src/rtc_transport/`, `src/push/` | `src/push/tests.rs` |
| Account / device recovery, key backup | `src/recovery_flow.rs`, `src/key_backup/`, `src/mls/account_recovery/`, `garth::security_transaction` | `src/views/recovery/tests.rs`, `src/key_backup/tests.rs` |
| Signal / WebSocket receive, observable sync state | `src/signal.rs`, `src/signal_receive_engine.rs`, `src/sync_engine.rs`, `src/transport/`, `garth::run`, `garth::replica` | `tests/server_contract.rs`, `src/state/tests/sync_states.rs` |

## Historical SDK gaps (reviewed 2026-12-11)

This section originally tracked SDK surfaces that failed to compile during the
2026-09-17 Authority-Commit migration. Every row below has been re-verified
against the current `arkret/spec/v1/` artifacts, `arkret-rust-sdk` exports, and
`inkson` product entry points (together with active cross-repo tasks `1156`,
`0927`, `2000`, and `2128` in `arkret-work/tasks/impl-active/`):

| Historical missing SDK surface | Spec source | Current status (2026-12-11) | Current SDK / Inkson evidence & named task |
| --- | --- | --- | --- |
| `DeviceRevokePayload` + revocation reason (`device revoke`) | `event-payload.schema.json#/$defs/device_revoke_payload` | **Wired** | `arkret_sdk::{DeviceRevokePayload, DeviceRevocationReason, event_spec::DeviceRevoke}` exported; wired via `src/operation/ak_ops/device_mls.rs::device_revoke` and `src/mls/account_recovery/rotation_transaction.rs::execute_device_revoke_security_rotation` from `src/views/settings/devices.rs`. |
| `ak.realm.authority.reset` Event kind + `RealmAuthorityRoot` `CurrentSelector` (`Realm admin ownership card`) | `spec/v1/zh/authz/capabilities.md` (`ak.realm.authority.reset`, `RealmAuthorityRootValue`) | **SDK/Selector Wired; UI Flow Still Gated** | `arkret_wire::CurrentSelector::RealmAuthorityRoot`, `RealmAuthorityRootValue`, `arkret_sdk::RealmAuthorityResetPayload`, and `event_spec::RealmAuthorityReset` are exported; `src/event_builders.rs::build_realm_authority_reset_control_intent` and `src/transport/realm_write.rs::reset_realm_authority` compile and `src/views/realm_admin/admin_panel/model.rs` reads `RealmAuthorityRoot`. However, `Ownership` card buttons (`owner-transfer-button`, `authority-reset-button`) in `src/views/realm_admin/admin_panel.rs` remain gated/no-op behind `governance_authoring_gate()` until the full authoring and acceptance proof UI is wired. |
| `MimiSubmitMessage{RequestBody,Outcome}`, `MimiIdentifierQueryResponseBody`, `MimiProxyDownloadResponseBody` (`MIMI interop`) | `mimi-operations.schema.json` / `arkret-service-api.openapi.yaml` | **SDK Wired; Partial Product UI** | `arkret_sdk::{MimiSubmitMessageRequestBody, MimiSubmitMessageResponseBody, MimiIdentifierQueryResponseBody, MimiProxyDownloadResponseBody}` and `http_client` methods (`mimi_identifier_query`, `mimi_proxy_download`, `mimi_submit_message`) are exported. `src/views/settings/mod.rs` (`.mimi-interop-panel`) and `src/views/settings/controller.rs` wire `query_mimi_identifiers` and `proxy_download_mimi_asset`; `mimi_submit_message` has no product UI call site yet. |
| `PolicySetStatePayload` (`Realm policy set-state`) | `event-payload.schema.json#/$defs/policy_set_state_payload` | **Wired** | `arkret_sdk::{PolicySetStatePayload, event_spec::PolicySetState}` exported; wired in `src/recovery_flow.rs` and `src/views/realm_admin/admin_panel/agent_policy.rs`. |
| `RecoveryPolicyPublishRequestBody` (`recovery policy publish`) | `recovery-policy.schema.json` | **Retired & Replaced (Wired)** | `RecoveryPolicyPublishRequestBody` was retired; recovery policy publication now submits an `ak.policy.set` Event with `RecoveryPolicyApprovalRequestBody` via `src/transport/key_backup.rs::put_recovery_policy` (`http.issue_recovery_policy_approval` + `http.submit_recovery_policy`). |
| `SidecarMlsBinding` (`Agent Sidecar MLS binding`) | `sidecar-operations.schema.json` | **Replaced & Wired** | Replaced in product code by `arkret_sdk::{AgentSidecarMlsContext, AgentSidecarAccessReadiness, PendingSidecarAccessReconciliation}`, wired in `src/sidecar.rs::HostedSidecarState` and `src/views/chat/` (`SidecarMlsBinding` in `arkret-models-crypto` is unused by `inkson`). |
| `MAX_PEER_RESOLVE_RESPONSE_BYTES` (`peer resolve response bound`) | `events-resolve` ceiling | **Retired** | Removed from `arkret/spec/v1/`, `arkret-rust-sdk`, and `inkson`; bounded resolution uses `MAX_EVENT_RESOLVE`, `PeerStreamScanResponseBody`, and SDK HTTP bounds. |
| `CommandResponseBody` / `command_unit_outcome` / `server_command_unit_outcome` | retired `command-unit.schema.json` | **Retired & Replaced** | `command-unit.schema.json` no longer exists in `arkret/spec/v1/artifacts/schemas/`; operations use domain-specific response DTOs (`AuthoritySubmitResponseBody`, `ConsentPrivateCommandResponseBody`, `PeerKeyPackagesClaimCommandResponseBody`, `SecurityTransaction`). |
| `BackupSeriesErase{Outcome,RequestBody}` (`backup series erase`) | `keys-operations.schema.json` (`keys_backups_delete_*`, `backup_series_erase_confirmation`) | **Replaced & Wired** | Replaced by `http_client::KeyBackupClient::{issue_key_backup_delete_challenge, delete_key_backup}` and `arkret_models_crypto::BackupSeriesEraseConfirmation`; wired through `src/mls/account_recovery/rotation_transaction.rs::execute_device_revoke_security_rotation`. |
| `DeviceReanchorPayload` (`fresh-device recovery re-anchor`) | `event-payload.schema.json#/$defs/device_reanchor_payload` | **Wired (Acceptance Tracked in `1156`)** | `arkret_sdk::{DeviceReanchorPayload, event_spec::DeviceReanchor}` exported and wired in `src/mls/account_recovery/recovery_transaction.rs::exact_device_reanchor_payload` (`execute_pcr_policy_recovery`). End-to-end 24-word encrypted content recovery and cross-station old-device exclusion acceptance remain tracked in `arkret-work/tasks/impl-active/2026-11-08-1156-recoverable-content-production.md` (`1156`). |
| `RecoveryPreparedPlan`, `UnsignedClientStepAttestation`, `RecoveryBackupClassUnlocked`, `build_recovery_unlock_proof`, `signed_event_digest_claim`, `build_self_principal_pcr_genesis_unit`, `agent_inception_notary`, `CORE_REDUCER_PROFILE` | `recovery-session.schema.json`, `security-transaction.schema.json`, `agent-operations.schema.json` | **Retired/Replaced & Wired (Tracked in `1156` / `0927` / `2000`)** | Old prototype symbols are retired. Replaced by: `arkret_bootstrap::build_pcr_genesis_unit` (`src/identity/principal_genesis.rs`), `arkret_models_crypto::{RecoveryTransactionCreateRequestBody, RecoveryUnit, RecoveryBackupUnlocked, RecoveryProofSummary}` + `src/recovery_flow.rs::build_recovery_unlock_proof_from_words` (`src/mls/account_recovery/recovery_transaction.rs`), and `arkret_sdk::managed_actor_authoring::prepare_agent_inception` (`src/agent_identity.rs`). Remaining work: content history recovery (`1156`), MLS admission/rejoin claim attestation (`0927`), and `0940` direct pubkey Agent authorization UI selector + joint E2E (`2000`, `2026-12-07-2000-final-rulings-downstream-sync.md`). |

`ProofSummary` was removed from this table: it was a misdiagnosis. The type
exists as `arkret_models_crypto::RecoverySessionProofSummary` (the session's
summary, carrying `verification_method`) alongside
`arkret_models_crypto::RecoveryProofSummary` (the transaction's, carrying
`quorum_participant_count`); inkson was naming a third, nonexistent one.
Likewise `BackupRotationKind`, `BackupRotationPlan`, `PreparedEventUnit`,
`agent_runtime_key_binding_digest` and `WindowStartRealmMetadata` are present
in the SDK and were import-path problems, not gaps. Of those,
`WindowStartRealmMetadata` is real but unreachable through the umbrella:
`arkret_sdk::sync` re-exports `sync_frames::{account_subscribe,
current_states, realm_state_snapshot}` and not `sync_frames::account_sync`,
so the call site names `arkret_models_collaboration` directly.

## SDK gaps closed by this round

Three of the gaps above were not "the SDK dropped a concept" but "the SDK had
not re-exposed a still-normative one". They were restored in
`arkret-rust-sdk` (never re-declared in inkson), and the inkson call sites are
now ordinary typed reads:

| Restored SDK surface | Where it now lives | Inkson capability it unblocked |
| --- | --- | --- |
| `ContactState`, `ContactView`, `ContactAgentProjection`, `DirectConversationSummary(State)`; `ContactPage.contacts` is `Vec<ContactView>` again | `arkret_models_collaboration::contact_operations`, re-exported at `arkret_sdk::*`. `ContactView` deserializes through a private wire struct that enforces the schema's conditional requirements (`next_prepare_input` exactly for `accepted`, `request_event_ref` for `pending_incoming`, `request_message` only there, `effective_scopes == bidirectional_scopes`) | contacts list, contact request / accept / reject UI, sidebar direct-chat targets, `accepted_human_contact_principals` in local state |
| Typed notification deltas: `NotificationDelta{id: NotificationIdentity, action, data: Option<NotificationData>}`, `NotificationData::{AgentRuntimeApproval, AgentRuntimeApprovalRemoval, OrdinaryProjection, OrdinaryRemoval}`, the two closed removal-reason vocabularies, and `verify_recipient_binding` | `arkret_models_collaboration::sync_frames::account_subscribe`, re-exported at `arkret_sdk::sync::*`. The branch is selected from the `id` form before `data` is parsed, so the overlapping `expired` / `superseded` reasons cannot cross branches | notification inbox, Agent runtime approval notifications, mention / message notification projections |
| `MemberRosterEntry`, `MemberRosterMembership`, `MemberRoster`, `AgentRuntimeApprovalNotificationData` | already present in `arkret_models_collaboration::account_subscribe_projections`; only the `arkret_sdk::sync` re-export was missing | typed member roster, member display ladder, roster-driven Kanban assignment |

Call sites moved with them: sync-frame types are addressed as
`arkret_sdk::sync::*` (the umbrella namespaces them under `sync`, and the
client no longer reaches for them at the crate root), and the roster membership
value is `MemberRosterMembership` — the two roster-visible states — not the
four-valued `MembershipState` of a Realm member current result.

## The error count this repo reports is a compiler artifact, not a measurement

Measured on 2026-09-17 against `arkret-rust-sdk@39aa9932` / `garth@90765ab`
with `cargo check -p inkson --all-targets --keep-going`.

`rustc` aborts after item-signature collection when any item signature fails to
resolve, so **no function body in the crate is ever type-checked** while a
single unresolved path remains in a signature position. The handoff's
"lib 271 + lib test 432 = 703" was produced in that state: it counted
resolution-phase errors only.

Resolving four signature-position paths (`garth::{RunOptions, SyncLoopControl,
TransportProvider}` in `src/signal_receive_engine.rs`,
`agent_operations` -> `agent_scope` in `src/views/agents/model.rs`,
`arkret_wire` -> `arkret_models_crypto` in `src/fresh_device_recovery.rs`,
`WindowStartRealmMetadata` in `src/views/realm_admin/metadata.rs`) let body
checking run for the first time and exposed ~1050 further errors that were
always there:

| Phase | Before this round | After |
| --- | --- | --- |
| resolution (`E0432/E0433/E0425/E0422/E0412/E0603/...`) | 379 | 383 |
| body / type checking (`E0599/E0609/E0560/E0061/E0308/E0277/...`) | 63 | 990 |
| `cargo` totals, lib / lib test | 271 / 432 | 807 / 1305 |

The "after" number is larger because the compiler now sees more of the crate,
not because the crate regressed: the resolution-phase count is flat, and no
error message present after this round is absent from a run with these fixes
reverted except the six this round newly unmasked. Any per-repo error count
quoted for this migration should be assumed to be a lower bound until that
repo's signatures all resolve.

## Historical state-family blockers (spec section 4, reviewed 2026-12-11)

Historical blockers from the 2026-09-17 migration snapshot, re-verified against
the current SDK and `inkson` codebase:

| Historical Inkson call sites | Current status (2026-12-11) | Current evidence & named task |
| --- | --- | --- |
| `src/state/current_index.rs` (`CurrentState::{revision, target}`, `CleanupTask.target`) | **Wired** | `arkret_wire::{CurrentSelector, CurrentState, CurrentRevision}` are wired across `src/state/current_index.rs` and `src/current_projection.rs`. |
| `src/operation/tests.rs`, `src/transport/tests/envelopes_payloads.rs` (`*_cell_writes` / `cell_write_projector`) | **Retired** | Protocol-level Cells and cell-write projectors were removed with no successor; no call sites remain. |
| `src/views/realm_admin/admin_panel*`, `src/transport/realm_write.rs` (`RealmAuthorityRootValue`, `REALM_AUTHORITY_RESET`, `build_realm_authority_reset_intent`) | **SDK/Builder Wired; Admin Ownership UI Gated** | `CurrentSelector::RealmAuthorityRoot` and `RealmAuthorityRootValue` are read by `src/current_projection.rs` and `src/views/realm_admin/admin_panel/model.rs`; `build_realm_authority_reset_control_intent` / `reset_realm_authority` compile; Ownership UI buttons remain gated behind `governance_authoring_gate()`. |
| `src/sync_engine.rs` `run_circle_scope_rotate_pass`; `src/circle_mls.rs` `MembershipRemovalSnapshot` | **Replaced & Wired (Tracked in `0927`)** | `run_circle_scope_rotate_pass` and `src/circle_mls.rs` are retired. Replaced by `src/mls/membership_removal.rs::MembershipRemovalSnapshot` over verified local MLS leaf bindings and `MemberRoster` current state; MLS admission/rejoin claim attestation and cross-station Welcome delivery remain tracked in `0927`. |
| `src/calendar.rs`, `src/views/kanban/tests/calendar_event.rs` (`calendar_schedule_revision_winner(_at_source)`) | **Wired** | `src/calendar.rs::build_calendar_rsvp_event` uses `arkret_sdk::CalendarScheduleProjection::from_winner` with `schedule_basis_event`; occurrence overrides and RSVP synced under `2128`. |
| `src/identity/principal_genesis.rs` (`composite_subject`, `seed_test_governance_result`) | **Retired** | Both symbols removed from `src/identity/principal_genesis.rs`. |

## Historical protocol residue (excised as of 2026-12-11)

All five legacy mechanism families listed in the 2026-09-17 snapshot have been
removed from `inkson/src/`:

| Historical residue | Current status (2026-12-11) | Successor in current codebase |
| --- | --- | --- |
| Seal family (`Seal`, `SealId`, `SealPrepareRequestBody`, `RealmSealFrontierView`, `accepted_seal_frontier`, `prepare_and_sign_pcr_successor`, `clear_prepared_pcr_successor`) | **Excised** | `RealmCommit`; recovery boundary checked by `garth::validate_recovery_commit_boundary`. |
| Governance / Seal / security frontier preflight (`refresh_realm_governance_frontier`, `seals_frontier_*`, `frontier_request`, `fetch_and_cache_frontier`, `current_security_frontier_leaves`, `preview_security_frontier_with_added_keypackages`, `singleton_security_frontier_leaf`) | **Excised** | `MlsCommitSubmission` + `src/mls/welcome_delivery.rs`; admission frontier preflight deleted. |
| Legacy Agent Sidecar *exchange* vocabulary (`AgentSidecarExchangeId`, `SidecarExchange{Request,Agent,Control}Fact`, `fold_sidecar_exchange`, `evaluate_sidecar_exchange_cache`, `agent_sidecar_exchange_event_set_digest`, `MESSAGE_METADATA_SIDECAR_EXCHANGE_BINDING_KEY`) | **Excised** | Current `AgentSidecarExchangeControl` / `AgentSidecarExchangeProjection` / `AgentSidecarEventExchangeBinding` in `src/sidecar.rs` and `src/sidecar_fold.rs`. |
| RHRK history-secret family (`LocalAuthoritativeHistorySecret`, `PendingHistorySecrets`, `KeyBackupFrontierRef`, `derive_and_retain_realm_history_secret`, `KeyBackupKeybag::MlsHistory`, `HistorySecretRange`) | **Excised** | Replaced by `1156` content-root & `ak.mls.history_grant` model (`src/mls/content_roots.rs`, `src/mls/account_recovery/`); SFrame RFC 9420 exporter retained under `src/media/` & `src/rtc_transport/`. |
| `EventInitialSubmission` / `EventsSubmitOutcome` / `AuthorizationLease` / `ControlProposalAck` (`events_submit_rejected_for_reason`, `ensure_events_submit_accepted`, `acquire_for_{events,intent}`, `delayed_initial_submission`, `is_actor_seq_cas_conflict_error`) | **Excised** | `EventCommitSubmission` / `EventAdmissionSubmission` / `AuthoritySubmitResponseBody` (`src/event_submit.rs`, `src/transport/`). |

## Active named tasks & remaining client boundaries (2026-12-11)

Remaining un-signed-off protocol/product items for `inkson` are tracked by named
cross-project tasks in `arkret-work/tasks/impl-active/`:

- **`1156`** (`2026-11-08-1156-recoverable-content-production.md`): 24-word encrypted content history recovery, `ak.mls.history_grant` end-to-end attachment/partial-epoch reads, old-device exclusion, and incomplete-recovery status UI acceptance.
- **`0927`** (`2026-11-30-0927-mls-admission-claim-attestation.md`): MLS post-join claim attestation, cross-station Welcome delivery & queue fault isolation, and full cross-repo gate sign-off.
- **`2000`** (`2026-12-07-2000-final-rulings-downstream-sync.md`): `0940` owned-Agent direct public-key authorization frontend UI selector and joint E2E alignment (`inkson` backend/state/`event_submit` synced; frontend selector UI & joint E2E pending).
- **`2128`** (`2026-12-06-2128-final-rulings-protocol-and-downstream.md`): Pin/encrypted poll/calendar instance/card draft synced in `inkson @ fd0c4bc7`; 6 pre-existing `inkson` closed-dispatch `Value` audit debts remain tracked in `arkret-rust-sdk`'s value audit (no new exemptions), and media/SFU `StopTrack` enforcement awaits backend control interface confirmation.
- **Unwired UI controls in `inkson`**: Realm admin `Ownership` card (`owner-transfer-button`, `authority-reset-button`) gated behind `governance_authoring_gate()`; MIMI `mimi_submit_message` UI surface (`query_mimi_identifiers` and `proxy_download_mimi_asset` are wired in Settings).

## Removed with the protocol

Deleted from this client because the concept no longer exists on the wire, with
no successor: Seal (incl. the PCR successor Seal journal), protocol-level Cell
and every cell projection, CBS execution planes, Bottom, Control Proposal Acks,
generic frontiers (events / Seal / MLS governance / security), Lattice ops,
`Predicate`/`Precondition`/`EventRequirements`/`StateWrite`, sequenced state,
causal register, or-set observed dots, ordered log, authority revision, the
history exporter and the whole RHRK history-key family
(`src/history_recovery.rs`, `src/history_ui.rs`, `src/state/history_*.rs`,
`src/mls/runtime/history_candidate_consumer.rs`), organization recovery key,
audited-E2EE, the full and relaxed MLS governance profiles, `security_frontier`,
`policy_root`, the create-locked `encryption_profile` and encryption floor,
`DurabilityPolicy` / `ContentScheme`, `AuthorizationLease` / `IngressReceipt`,
`EventSubmitContext`, and the Agent Sidecar *exchange* vocabulary.

The MLS exporter under `src/media/` and `src/rtc_transport/` is the SFrame
RFC 9420 exporter, is required by the spec, and is retained.
