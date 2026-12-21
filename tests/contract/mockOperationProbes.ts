import { additionalOperationProbe } from "./remainingOperationProbes";
import { NATIVE_AUTHORITY_OPERATIONS_WITH_MOCK_RESPONSES } from "./mockOperationCoverage";
import { nativeReadProbe } from "./nativeReadEvidence";
import { expect } from "@playwright/test";
import {
  BOB_ACCOUNT_ID, CURRENT_ACCOUNT_ACTOR_ID, CURRENT_ACCOUNT_ID, CURRENT_ASSISTANT_ACCOUNT_ID, CURRENT_ASSISTANT_CORE_ID,
  CURRENT_PRINCIPAL_DID, DEMO_INVITE_ID, DEMO_REALM,
  INVITED_REALM, inksonWire, validateMockSchema,
} from "../e2e/mockArkretApi";
import { concretePath, driveOnce, type MockOperation } from "./mockShapeDriver";

type Handler = Parameters<typeof driveOnce>[0];
export type ProbeRequest = Parameters<typeof driveOnce>[1];
const requestId = "ak:request:01964137-0000-7000-8000-000000000002";
const native = () => inksonWire<Record<string, any>>("mock-realm-fixture", { salt: 9, title: "Arkret Demo Realm", board: true });
let cachedNative: Record<string, any> | undefined;

export const VALID_REQUEST_OPERATIONS = new Set([
  ...NATIVE_AUTHORITY_OPERATIONS_WITH_MOCK_RESPONSES,
  "ak.self.call.ice_configuration.read.resolve.v1",
  "ak.self.invite_receive_policy.resource.replace.v1",
]);

export async function operationProbe(operation: MockOperation, handler: Handler): Promise<ProbeRequest> {
  const archival = nativeReadProbe(operation);
  if (archival) return archival;
  if (operation.operation_id === "ak.self.blob.resource.get.v1") return { method: "GET", url: "https://local.host/_arkret/self/blobs/ak:blob:sha256:431ced6916a2a21a156e38701afe55bbd7f88969fbbfc56d7fe099d47f265460" };
  const additional = await additionalOperationProbe(operation, handler);
  if (additional) return additional;
  const directory = operation.path_template.startsWith("/_arkret/find/directory/");
  const path = concretePath(operation.path_template.replaceAll("{agent_id}", CURRENT_ASSISTANT_CORE_ID));
  const request: ProbeRequest = {
    url: `https://${directory ? "directory.example" : "local.host"}${path}`,
    method: operation.method,
    ...(operation.method === "GET" || operation.method === "HEAD" ? {} : { postData: {
      actor_id: CURRENT_ACCOUNT_ACTOR_ID, handle: "bob:local.host", limit: 1, realm_id: DEMO_REALM,
      locator_id: "ak:invite_locator:01964137-0000-7000-8000-0000000000b1",
      events: [{ realm_id: DEMO_REALM }],
    } }),
    headers: { ...(directory ? {} : { authorization: "Bearer sx:e2e-token" }) },
  };
  if (directory) {
    if (path.endsWith("/realms/search")) request.postData = { query: "demo", limit: 1 };
    if (path.endsWith("/realms/resolve")) request.postData = { realm_id: DEMO_REALM };
    return request;
  }
  switch (operation.operation_id) {
    case "ak.edge.push.device_registration.command.register.v1":
      request.postData = inksonWire("mock-push-register", {});
      break;
    case "ak.edge.push.device_registration.command.unregister.v1":
      request.postData = inksonWire("mock-push-unregister", {});
      break;
    case "ak.gate.account.device_pairing.command.create.v1":
      request.postData = inksonWire("mock-pairing-create", CURRENT_ACCOUNT_ID);
      break;
    case "ak.gate.account.session_grant.command.revoke.v1":
      request.postData = { request_id: requestId };
      break;
    case "ak.self.account.stream.subscribe.v1":
      request.postData = {};
      break;
    case "ak.gate.account.recovery_policy_approval.command.issue.v1": {
      cachedNative ??= native();
      const { commit, event } = cachedNative.source_create;
      request.postData = {
        realm_id: commit.stream_ref.realm_id,
        event_id: event.event_id,
        event_digest: inksonWire<{ digest: string }>("sha256-canonical-json", { value: event }).digest,
      };
      break;
    }
    case "ak.self.call.ice_configuration.read.resolve.v1":
      request.postData = { scope_ref: {kind:"realm",realm_id:DEMO_REALM}, call_id: "ak:call:AbhvODyrIRCskAIoS9IXLjMfD-Zsr8lwDpiCU_zLR4it",
        actor_id: CURRENT_ACCOUNT_ACTOR_ID, endpoint: {kind:"device",device_id: "ak:device:01964137-0000-7000-8000-0000000000a1"}, ice_transport_kind: "p2p" };
      validateMockSchema("schemas/media-operations.schema.json#/$defs/media_ice_configuration_request_body", request.postData);
      break;
    case "ak.self.invite_receive_policy.resource.replace.v1":
      request.postData = (await driveOnce(handler, { method: "GET", url: request.url }))?.body;
      validateMockSchema("schemas/invite-receive-policy.schema.json", request.postData);
      break;
    case "ak.open.invite_locator.read.resolve.v1": request.postData = { locator_token: "e2e_invite_locator_token_00000001" }; break;
    case "ak.self.invite_locator.command.issue.v1":
      request.postData = { ttl_ms: 900_000, single_use: false };
      request.headers = { ...request.headers, "idempotency-key": "01964137-0000-7000-8000-0000000000a1" }; break;
    case "ak.self.invites.command.dispatch.v1":
      request.headers = { ...request.headers, "idempotency-key": "01964137-0000-7000-8000-0000000000a1" }; break;
    case "ak.self.contact.prestate.read.resolve.v1":
      request.postData = { trust_domain: "ak:trust_domain:server.local", peer: { kind: "human", account_id: BOB_ACCOUNT_ID } }; break;
    case "ak.self.realm_state_snapshot.head.read.resolve.v1":
      request.postData = {stream_ref: {kind: "realm", realm_id: DEMO_REALM}}; break;
    case "ak.self.signal.command.send.v1":
      request.postData = {signals: []}; break;
    case "ak.self.keys.read.lookup.v1": request.postData = { device_key_selectors: [{ account_id: CURRENT_ACCOUNT_ID, device_ids: ["ak:device:01964137-0000-7000-8000-0000000000a1"] }] }; break;
    case "ak.self.direct_conversation.read.resolve.v1": request.postData = { peer: { kind: "human", account_id: BOB_ACCOUNT_ID } }; break;
    case "ak.self.account.current_principal.resource.get.v1": break;
    case "ak.self.current_state.read.exact.v1":
      cachedNative ??= native();
      request.postData = { stream_ref: {kind: "realm", realm_id: DEMO_REALM}, selector: { kind: "agent_interaction", agent_account_id: cachedNative.managed_agent.account_id } };
      break;
    case "ak.self.committed_event.read.scan.v1":
      cachedNative ??= native();
      request.postData = { stream_ref: cachedNative.committed_events[0].commit.stream_ref, after_position: null, limit: 100 };
      break;
    case "ak.self.committed_event.stream.subscribe.v1":
      request.postData = { stream_refs: [{kind:"realm", realm_id: DEMO_REALM}] };
      break;
    case "ak.self.signer_keys.read.resolve.v1": {
      cachedNative ??= native();
      const fact = cachedNative.signer_facts[1];
      const full = cachedNative.committed_events.find((full: any) => full.event.event_id === fact.event_id);
      request.postData = { request_id: requestId, stream_ref: {kind:"realm",realm_id:DEMO_REALM}, queries: [{
        verification_mode: "historical_event", sender_kind: "account_device", actor: fact.actor,
        device_id: fact.device_id, verification_method: fact.verification_method,
        committed_event_ref: { event_id: full.event.event_id, commit_id: full.commit.commit_id, stream_position: full.commit.stream_position },
      }] };
      break;
    }
    case "ak.self.committed_event.resource.get.v1":
      cachedNative ??= native();
      request.url = `https://local.host/_arkret/self/committed-events/${encodeURIComponent(cachedNative.source_create.event.event_id)}`;
      break;
    case "ak.self.events.command.submit.v1":
      cachedNative ??= native();
      request.postData = { event: cachedNative.committed_events.find((full: any) => full.event.kind === "ak.member.state").event };
      break;
    case "ak.self.realm_join.command.prepare.v1":
    case "ak.self.realm_join.read.preview.v1":
      request.postData = { request_id: requestId, target: { realm_id: INVITED_REALM, invite_id: DEMO_INVITE_ID } };
      break;
    default:
      request.url += `?realms=${encodeURIComponent(DEMO_REALM)}&subject=ak:did_core:web:bob.example`;
  }
  return request;
}
