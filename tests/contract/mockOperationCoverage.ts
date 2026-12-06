import { IMPLEMENTED_REMAINING_OPERATIONS } from "./remainingOperationProbes";
import { NATIVE_READ_OPERATIONS } from "./nativeReadEvidence";
// Operations with no implemented contract in this browser UI mock. Each must
// fail before fulfill except the named registered refusals below; implementing
// a positive producer still requires a valid scenario.
export const UNIMPLEMENTED_OPERATIONS = new Set<string>(
[
  "ak.edge.applet.actor.read.resolve.v1",
  "ak.edge.applet.configuration.command.execute.v1",
  "ak.edge.applet.read.describe.v1",
  "ak.edge.applet.managed_actor.command.author.v1",
  "ak.edge.applet.read.ping.v1",
  "ak.edge.applet.read.protocol_metadata.v1",
  "ak.edge.applet.realm.read.resolve.v1",
  "ak.edge.applet.third_party_locations.read.list.v1",
  "ak.edge.applet.third_party_users.read.list.v1",
  "ak.edge.applet.command.transaction.v1",
  "ak.edge.push.command.notify.v1",
  "ak.edge.push.command.apply_registration.v1",
  "ak.gate.account.exchange.create_handoff.v1",
  "ak.gate.account.read.claim_device_pairing_code.v1",
  "ak.gate.account.command.finalize_device_pairing.v1",
  "ak.gate.account.command.issue_did_binding_challenge.v1",
  "ak.gate.account.command.request_erasure.v1",
  "ak.gate.account.command.abandon_identity_creation.v1",
  "ak.gate.account.command.issue_identity_binding_challenge.v1",
  // Retained in the original review scope; the signed transport producer below
  // removes it from this set without claiming native authority ledger coverage.
  "ak.gate.account.command.logout.v1",
  "ak.gate.account.read.onboarding.v1",
  "ak.gate.account.command.issue_recovery_completion_grant.v1",
  "ak.gate.account.command.issue_recovery_policy_approval.v1",
  "ak.gate.account.command.issue_session_grant.v1",
  "ak.gate.account.command.refresh_session_grant.v1",
  "ak.open.agent_pairing.read.resolve.v1",
  "ak.open.agent_pairing.command.submit_runtime_key_request.v1",
  "ak.open.agent_pairing.read.runtime_key_request_status.v1",
  "ak.open.identity.read.resolution.v1",
  "ak.open.realm_authority.read.bundle.v1",
  "ak.peer.account_status.command.submit.v1",
  "ak.peer.account_status.read.resolve.v1",
  "ak.peer.applet.configuration.command.submit.v1",
  "ak.peer.consent.read.current.v1",
  "ak.peer.consent.command.publish_effects.v1",
  "ak.peer.consent.command.proxy.v1",
  "ak.peer.consent.command.request.v1",
  "ak.peer.contacts.command.submit.v1",
  "ak.peer.erasure_receipt.command.submit.v1",
  "ak.peer.erasure_receipt.resource.get.v1",
  "ak.peer.events.command.submit.v1",
  "ak.peer.invites.command.submit.v1",
  "ak.peer.keys.keypackages.command.claim.v1",
  "ak.peer.keys.keypackages.read.claim.v1",
  "ak.peer.keys.read.lookup.v1",
  "ak.peer.mls.read.claim_finality.v1",
  "ak.peer.mls.command.reconcile_recovery_scope.v1",
  "ak.peer.mls.read.group_state_material.v1",
  "ak.peer.mls.read.roster_authority.v1",
  "ak.peer.realm_actor.read.material.v1",
  "ak.peer.realm_authority.command.handoff.v1",
  "ak.peer.realm_join.read.bootstrap.v1",
  "ak.peer.realm_join.read.preview.v1",
  "ak.peer.call.invitation.command.relay.v1",
  "ak.peer.call.invitation.read.admission.v1",
  "ak.peer.call.media.exchange.issue_token.v1",
  "ak.peer.signal.command.relay.v1",
  "ak.peer.strand.watch.command.audit_read.v1",
  "ak.peer.strand.watch.read.current.v1",
  "ak.peer.committed_event.read.scan.v1",
  "ak.root.identity.document.resource.get.v1",
  "ak.root.identity.log.read.list.v1",
  "ak.root.identity.organization_registration.resource.get.v1",
  "ak.root.identity.organization_registration.command.ensure.v1",
  "ak.root.identity.organization_registration.command.prepare.v1",
  "ak.root.identity.organization_registration.command.refresh.v1",
  "ak.root.identity.organization_registration.command.revoke.v1",
  "ak.root.identity.receipts.read.list.v1",
  "ak.self.recovery_session.command.create.v1",
  "ak.self.recovery_session.resource.get.v1",
  "ak.self.recovery_session.command.submit_proof.v1",
  "ak.root.identity.service_registration.resource.get.v1",
  "ak.root.identity.service_registration.command.ensure.v1",
  "ak.root.identity.command.submit_did_operation.v1",
  "ak.self.account.command.revoke_cursor.v1",
  "ak.self.account_data.read.list.v1",
  "ak.self.actor_private_events.command.submit.v1",
  "ak.self.actor_profile.read.resolve.v1",
  "ak.self.agent.participation.resource.replace.v1",
  "ak.self.applet.command.install.v1",
  "ak.self.applet.install.command.preview.v1",
  "ak.self.applet.authority.read.material.v1",
  "ak.self.applet.bot.command.preview.v1",
  "ak.self.applet.configuration.command.submit.v1",
  "ak.self.applet.ghost.command.preview.v1",
  "ak.self.applet.command.revoke.v1",
  "ak.self.applet.revoke.command.preview.v1",
  "ak.self.blob.resource.head.v1",
  "ak.self.blob.command.presign.v1",
  "ak.self.consent.read.current.v1",
  "ak.self.consent.command.request.v1",
  "ak.self.consent.read.list.v1",
  "ak.self.events.read.delivery_status.v1",
  "ak.self.identity.read.resolution_audit.v1",
  "ak.self.keys.backups.command.delete.v1",
  "ak.self.keys.backups.command.issue_delete_challenge.v1",
  "ak.self.keys.backups.command.unlock.v1",
  "ak.self.keys.backups.command.issue_unlock_challenge.v1",
  "ak.self.keys.keypackages.command.claim.v1",
  "ak.self.keys.keypackages.read.claim.v1",
  "ak.self.keys.keypackages.read.disposal.v1",
  "ak.self.mls.command.issue_join_receipt.v1",
  "ak.self.keys.keypackages.command.consume.v1",
  "ak.self.keys.keypackages.command.revoke.v1",
  "ak.self.management_review.command.decide.v1",
  "ak.self.management_review.command.request.v1",
  "ak.self.management_review.read.status.v1",
  "ak.self.media_service_binding.read.resolve.v1",
  "ak.self.mls.command.reconcile_recovery_scope.v1",
  "ak.self.mls.content_recovery.resource.get.v1",
  "ak.self.mls.content_recovery.command.stage_manifest.v1",
  "ak.self.mls.read.group_state_material.v1",
  "ak.self.mls.read.roster_authority.v1",
  "ak.self.read_cursor.read.list.v1",
  "ak.self.realm_actor.read.material.v1",
  "ak.self.realm_link.read.list.v1",
  "ak.self.realm_organization.read.list.v1",
  "ak.self.call.invitation.command.send.v1",
  "ak.self.call.media.exchange.issue_token.v1",
  "ak.self.security_transaction.command.create.v1",
  "ak.self.security_transaction.resource.get.v1",
  "ak.self.security_transaction.command.continue.v1",
  "ak.self.strand.watch.command.audit_read.v1",
]);

// This deployment-level refusal is observed without exercising native authority.
// Keep these operations unimplemented and excluded from positive coverage.
export const UNIMPLEMENTED_PROBLEM_OPERATIONS = new Set([
  "ak.gate.account.command.issue_recovery_policy_approval.v1",
  "ak.self.keys.backups.command.issue_unlock_challenge.v1",
]);

export const NATIVE_AUTHORITY_OPERATIONS_WITH_MOCK_RESPONSES = new Set([
  "ak.self.events.command.submit.v1",
]);

// Provider-authenticated traffic requires native fixtures not executed by this suite.
// A client mock must fail before emitting an invented provider response.
for (const operation of IMPLEMENTED_REMAINING_OPERATIONS) UNIMPLEMENTED_OPERATIONS.delete(operation);
for (const operation of NATIVE_READ_OPERATIONS) UNIMPLEMENTED_OPERATIONS.delete(operation);

export const PROVIDER_FIXTURE_OPERATIONS = new Set<string>(
[
  "ak.open.mimi.command.request_consent.v1",
  "ak.open.mimi.command.update_consent.v1",
  "ak.open.mimi.read.identifiers.v1",
  "ak.open.mimi.exchange.request_key_material.v1",
  "ak.open.mimi.command.proxy_download.v1",
  "ak.open.mimi.command.submit_message.v1",
  "ak.open.mimi.command.notify.v1",
  "ak.open.mimi.command.update_room.v1"
]);

export const CONDITIONAL_OPERATIONS = new Set([
  "ak.self.realm_join.command.prepare.v1", "ak.self.realm_join.read.preview.v1",
]);
export const ACCOUNT_AUTHORITY_OPERATIONS = new Set(["ak.gate.account.command.register.v1"]);

export const MOCK_INSTALLS = [
  {},
  { preseedRecoveryMaterial: true, includeLowFloorRealm: true,
    includePrincipalControlRealm: true, seedDefaultActiveAgent: true, invitePreview: "disclosed" as const },
];
