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
  "ak.edge.applet.read.ping.v1",
  "ak.edge.applet.protocol.resource.get.v1",
  "ak.edge.applet.realm.read.resolve.v1",
  "ak.edge.applet.third_party_location.read.resolve.v1",
  "ak.edge.applet.ghost.read.resolve.v1",
  "ak.edge.applet.transaction.command.submit.v1",
  "ak.edge.capture_blob.command.upload.v1",
  "ak.edge.push.command.notify.v1",
  "ak.edge.push.registration.command.apply.v1",
  "ak.gate.account.authentication_handoff.exchange.create.v1",
  "ak.gate.account.device_pairing.command.claim_code.v1",
  "ak.gate.account.erasure_request.command.create.v1",
  "ak.gate.account.erasure_request.command.recover.v1",
  "ak.gate.account.erasure_request.resource.get.v1",
  "ak.gate.account.identity_creation.command.abandon.v1",
  // Retained in the original review scope; the signed transport producer below
  // removes it from this set without claiming native authority ledger coverage.
  "ak.gate.account.command.logout.v1",
  "ak.gate.account.read.onboarding.v1",
  "ak.gate.account.recovery_completion_grant.command.issue.v1",
  "ak.gate.account.recovery_policy_approval.command.issue.v1",
  "ak.gate.account.security_rotation_approval.command.issue.v1",
  "ak.gate.account.session_grant.command.issue.v1",
  "ak.gate.account.session_grant.command.refresh.v1",
  "ak.open.principal.resolution.resource.get.v1",
  "ak.open.realm_authority_bundle.read.resolve.v1",
  "ak.peer.account_status.command.submit.v1",
  "ak.peer.account_status.read.resolve.v1",
  "ak.peer.agent.action_request.command.settle.v1",
  "ak.peer.applet.configuration.command.submit.v1",
  "ak.peer.consent.read.current.v1",
  "ak.peer.consent.effect.command.publish.v1",
  "ak.peer.consent.command.proxy.v1",
  "ak.peer.consent.command.request.v1",
  "ak.peer.contact.command.submit.v1",
  "ak.peer.erasure_receipt.command.submit.v1",
  "ak.peer.erasure_receipt.resource.get.v1",
  "ak.peer.events.command.submit.v1",
  "ak.peer.invites.command.submit.v1",
  "ak.peer.keys.keypackages.command.claim.v1",
  "ak.peer.keys.keypackage_claim.read.resolve.v1",
  "ak.peer.keys.read.lookup.v1",
  "ak.peer.mls.claim_finality.read.resolve.v1",
  "ak.peer.mls.removal_target.read.resolve.v1",
  "ak.peer.mls.first_leaf.command.reconcile.v1",
  "ak.peer.mls.recovery_scope.command.reconcile.v1",
  "ak.peer.mls.group_state_material.read.resolve.v1",
  "ak.peer.mls.roster_authority.read.resolve.v1",
  "ak.peer.realm_actor.material.read.resolve.v1",
  "ak.peer.realm_authority.command.handoff.v1",
  "ak.peer.realm_join.read.bootstrap.v1",
  "ak.peer.realm_join.read.preview.v1",
  "ak.peer.call.invitation.command.relay.v1",
  "ak.peer.call.invitation_admission.read.resolve.v1",
  "ak.peer.call.media_token.exchange.issue.v1",
  "ak.peer.signal.command.relay.v1",
  "ak.peer.current_state.read.exact.v1",
  "ak.peer.committed_event.read.scan.v1",
  "ak.root.identity.document.read.resolve.v1",
  "ak.root.identity.log.read.list.v1",
  "ak.root.identity.organization_registration.resource.get.v1",
  "ak.root.identity.organization_registration.command.ensure.v1",
  "ak.root.identity.organization_registration.command.prepare.v1",
  "ak.root.identity.organization_registration.command.revoke.v1",
  "ak.root.identity.receipt.read.list.v1",
  "ak.self.recovery_session.command.create.v1",
  "ak.self.recovery_session.resource.get.v1",
  "ak.self.recovery_session.proof.command.submit.v1",
  "ak.root.identity.service_registration.read.resolve.v1",
  "ak.root.identity.service_registration.command.ensure.v1",
  "ak.root.identity.did_operation.command.submit.v1",
  "ak.self.account_data.read.list.v1",
  "ak.self.actor_private_events.command.submit.v1",
  "ak.self.actor_profile.read.resolve.v1",
  "ak.self.agent.action_request.command.settle.v1",
  "ak.self.agent.action_request.read.list.v1",
  "ak.self.agent.participation.resource.get.v1",
  "ak.self.applet.command.install.v1",
  "ak.self.applet.install.read.preview.v1",
  "ak.edge.applet.authority_material.read.resolve.v1",
  "ak.self.applet.configuration.command.submit.v1",
  "ak.self.applet.command.revoke.v1",
  "ak.self.applet.revoke.read.preview.v1",
  "ak.self.blob.resource.head.v1",
  "ak.self.blob.command.presign.v1",
  "ak.self.consent.read.current.v1",
  "ak.self.consent.command.request.v1",
  "ak.self.consent.read.list.v1",
  "ak.self.committed_event.delivery_status.resource.get.v1",
  "ak.self.identity.resolution_audit.read.list.v1",
  "ak.self.keys.backup.command.erase.v1",
  "ak.self.keys.backup.delete_challenge.command.issue.v1",
  "ak.self.keys.backup.command.unlock.v1",
  "ak.self.keys.backup.unlock_challenge.command.issue.v1",
  "ak.self.keys.keypackages.command.claim.v1",
  "ak.self.keys.keypackage_claim.read.resolve.v1",
  "ak.self.keys.keypackage_disposal.read.resolve.v1",
  "ak.self.mls.removal_target.read.resolve.v1",
  "ak.self.endpoint_reconfirmation.command.register.v1",
  "ak.gate.station.endpoint_reconfirmation.command.exchange.v1",
  "ak.self.keys.keypackages.command.consume.v1",
  "ak.self.keys.keypackages.command.revoke.v1",
  "ak.self.media_service_binding.read.resolve.v1",
  "ak.self.mls.first_leaf.command.reconcile.v1",
  "ak.self.mls.recovery_scope.command.reconcile.v1",
  "ak.self.mls.content_recovery.resource.get.v1",
  "ak.self.mls.group_state_material.read.resolve.v1",
  "ak.self.mls.roster_authority.read.resolve.v1",
  "ak.self.read_cursor.read.list.v1",
  "ak.self.realm_actor.material.read.resolve.v1",
  "ak.self.realm_link.read.list.v1",
  "ak.self.realm_organization.read.list.v1",
  "ak.self.call.invitation.command.send.v1",
  "ak.self.call.media_token.exchange.issue.v1",
  "ak.self.security_transaction.command.create.v1",
  "ak.self.security_transaction.resource.get.v1",
  "ak.self.security_transaction.command.continue.v1",
]);

// This deployment-level refusal is observed without exercising native authority.
// Keep these operations unimplemented and excluded from positive coverage.
export const UNIMPLEMENTED_PROBLEM_OPERATIONS = new Set([
  "ak.gate.account.recovery_policy_approval.command.issue.v1",
  "ak.self.keys.backup.unlock_challenge.command.issue.v1",
]);

export const NATIVE_AUTHORITY_OPERATIONS_WITH_MOCK_RESPONSES = new Set([
  "ak.self.events.command.submit.v1",
  "ak.self.current_state.read.exact.v1",
  "ak.gate.account.device_pairing.command.create.v1",
]);

// Provider-authenticated traffic requires native fixtures not executed by this suite.
// A client mock must fail before emitting an invented provider response.
for (const operation of IMPLEMENTED_REMAINING_OPERATIONS) UNIMPLEMENTED_OPERATIONS.delete(operation);
for (const operation of NATIVE_READ_OPERATIONS) UNIMPLEMENTED_OPERATIONS.delete(operation);

export const PROVIDER_FIXTURE_OPERATIONS = new Set<string>(
[
  "ak.peer.mimi.consent.command.request.v1",
  "ak.peer.mimi.consent.command.update.v1",
  "ak.open.mimi.identifier.read.lookup.v1",
  "ak.peer.mimi.key_material.exchange.request.v1",
  "ak.peer.mimi.media.command.proxy_download.v1",
  "ak.peer.mimi.message.command.submit.v1",
  "ak.peer.mimi.strand.command.notify.v1",
  "ak.peer.mimi.strand.command.update.v1"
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
