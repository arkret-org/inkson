import { CURRENT_ACCOUNT_ACTOR_ID, CURRENT_ACCOUNT_ID, CURRENT_ASSISTANT_CORE_ID, CURRENT_PRINCIPAL_DID,
  DEMO_REALM, inksonWire, validateMockSchema } from "../e2e/mockArkretApi";
import { driveOnce, type MockOperation } from "./mockShapeDriver";
import { gateLogoutRequest } from "./gateLogoutProbe";

type Handler = Parameters<typeof driveOnce>[0];
type Request = Parameters<typeof driveOnce>[1];
export const PRIVATE_SUBMIT = "https://local.host/_arkret/self/actor-private-events";
export const BLOCKLIST_KEY = "ak.account.blocklist";
export const AVATAR = "ak:blob:sha256:431ced6916a2a21a156e38701afe55bbd7f88969fbbfc56d7fe099d47f265460";
export const DEVICE_ID = "ak:device:01964137-0000-7000-8000-0000000000a1";
let fixture: any;
export const remainingFixture = () => fixture ??= inksonWire<any>("mock-realm-fixture", { salt: 9, title: "Arkret Demo Realm", board: true });
export const IMPLEMENTED_REMAINING_OPERATIONS = new Set([
  "ak.gate.account.command.logout.v1",
  "ak.edge.applet.read.ping.v1", "ak.edge.applet.read.describe.v1", "ak.edge.applet.protocol.resource.get.v1",
  "ak.edge.applet.realm.read.resolve.v1", "ak.edge.applet.third_party_location.read.resolve.v1",
  "ak.peer.committed_event.read.scan.v1", "ak.peer.current_state.read.exact.v1",
  "ak.open.realm_authority_bundle.read.resolve.v1", "ak.root.identity.document.read.resolve.v1",
  "ak.root.identity.log.read.list.v1", "ak.root.identity.receipt.read.list.v1",
  "ak.self.account_data.read.list.v1", "ak.self.actor_private_events.command.submit.v1",
  "ak.self.blob.resource.head.v1", "ak.self.committed_event.delivery_status.resource.get.v1",
  "ak.self.realm_link.read.list.v1",
  "ak.self.realm_organization.read.list.v1",
  "ak.self.read_cursor.read.list.v1", "ak.self.agent.participation.resource.get.v1",
]);

export function accountDataRequest(revision: number, deletion = false, key = BLOCKLIST_KEY): any {
  const encrypted = deletion ? undefined : inksonWire<any>("mock-account-data-value", {
    account_id: CURRENT_ACCOUNT_ID, key: BLOCKLIST_KEY, plaintext: { entries: [] },
  });
  return inksonWire("mock-operation-request", { operation: "account_data",
    realm_id: remainingFixture().identity.principal_control_realm_id,
    controller_account_id: CURRENT_ACCOUNT_ID, controller_did: CURRENT_PRINCIPAL_DID, delete: deletion,
    payload: { key, expected_server_revision: revision, ...(deletion ? { tombstone: true } : { encrypted_payload: encrypted }) },
  });
}

export function participationRequest(expected: number, strand?: string, allowed = true, realm = DEMO_REALM): any {
  return inksonWire("mock-operation-request", { operation: "agent_participation",
    controller_account_id: CURRENT_ACCOUNT_ID, controller_did: CURRENT_PRINCIPAL_DID,
    payload: { agent_id: CURRENT_ASSISTANT_CORE_ID, expected_server_revision: String(expected),
      target_scope: strand ? { kind: "strand", realm_id: realm, strand_id: strand } : { kind: "realm", realm_id: realm },
      selection: { message_creation_allowed: allowed, reaction_addition_allowed: true, reaction_removal_allowed: true,
        third_party_mention_delivery_allowed: false, acting_on_behalf_allowed: false } },
  });
}

export function readCursorRequest(position?: any): any {
  const current = remainingFixture();
  return inksonWire("mock-operation-request", { operation: "read_cursor",
    controller_account_id: CURRENT_ACCOUNT_ID, controller_did: CURRENT_PRINCIPAL_DID,
    realm_id: DEMO_REALM, payload: { read_scope: { kind: "realm" },
      position: position ?? { event_id: current.committed_events[0].event.event_id, hlc: "01970e589d21-0001-a13f9c2e" } },
  });
}

export async function additionalOperationProbe(operation: MockOperation, handler: Handler): Promise<Request | undefined> {
  const id = operation.operation_id;
  if (!IMPLEMENTED_REMAINING_OPERATIONS.has(id) && id !== "ak.self.account_data.resource.get.v1") return undefined;
  if (id === "ak.gate.account.command.logout.v1") return gateLogoutRequest();
  const host = id.startsWith("ak.edge.applet.") ? "applet.example" : "local.host";
  const request: Request = { url: `https://${host}${operation.path_template}`, method: operation.method,
    headers: { authorization: "Bearer sx:e2e-token" } };
  if (id.startsWith("ak.edge.applet.")) {
    request.headers = {};
    request.url = request.url.replace("{protocol}", "contract").replace("{realm_id_or_alias}", "contract-room");
    if (id === "ak.edge.applet.third_party_location.read.resolve.v1") request.url += "?protocol=contract&external_id=contract-room";
    return request;
  }
  if (id === "ak.peer.committed_event.read.scan.v1" || id === "ak.peer.current_state.read.exact.v1") {
    request.headers = { "source-service-id": CURRENT_ACCOUNT_ID.station_id, "destination-service-id": CURRENT_ACCOUNT_ID.station_id };
    request.postData = id === "ak.peer.current_state.read.exact.v1" ? { realm_id: DEMO_REALM,
      requester_account_id: CURRENT_ACCOUNT_ID, selector: { kind: "strand_watch", strand_id: remainingFixture().ids.review, watcher_actor_id: CURRENT_ACCOUNT_ACTOR_ID } }
      : { realm_id: DEMO_REALM, stream_ref: remainingFixture().committed_events[0].commit.stream_ref, after_position: null, limit: 100 };
    validateMockSchema(id === "ak.peer.current_state.read.exact.v1" ? "schemas/exact-current-state-read.schema.json#/$defs/peer_exact_current_state_read_request_body"
      : "schemas/authority-commit-operations.schema.json#/$defs/stream_scan_request_body", request.postData);
    return request;
  }
  if (id.startsWith("ak.root.identity.")) {
    request.url += `?did=${encodeURIComponent(CURRENT_PRINCIPAL_DID)}`; return request;
  }
  if (id.startsWith("ak.self.account_data.") || id === "ak.self.actor_private_events.command.submit.v1") {
    const address = `https://local.host/_arkret/self/account-data/${encodeURIComponent(BLOCKLIST_KEY)}`;
    const current = await driveOnce(handler, { method: "GET", url: address });
    const revision = Number((current?.body as any)?.revision ?? (current?.body as any)?.current_revision ?? 0);
    if (id === "ak.self.actor_private_events.command.submit.v1") {
      request.postData = accountDataRequest(revision);
      validateMockSchema("schemas/service-operation-dtos.schema.json#/$defs/ActorPrivateEventSubmitRequestBody", request.postData);
    } else {
      if (current?.status !== 200) {
        const written = await driveOnce(handler, { method: "POST", url: PRIVATE_SUBMIT, postData: accountDataRequest(revision) });
        if (written?.status !== 200) throw new Error("blocklist precondition failed");
      }
      if (id === "ak.self.account_data.resource.get.v1") request.url = address;
    }
    return request;
  }
  if (id === "ak.self.blob.resource.head.v1") { request.url += `?blob_ref=${encodeURIComponent(AVATAR)}`; return request; }
  if (id === "ak.self.committed_event.delivery_status.resource.get.v1") {
    const eventId = remainingFixture().committed_events[0].event.event_id;
    validateMockSchema("schemas/common-ids.schema.json#/$defs/event_id", eventId);
    request.url = request.url.replace("{event_id}", encodeURIComponent(eventId));
    return request;
  }
  if (id === "ak.self.read_cursor.read.list.v1") {
    const advanced = await driveOnce(handler, { method: "POST", url: PRIVATE_SUBMIT, postData: readCursorRequest() });
    if (advanced?.status !== 200) throw new Error("read cursor precondition failed");
    request.url += `?realm_id=${encodeURIComponent(DEMO_REALM)}`; return request;
  }
  if (id === "ak.self.agent.participation.resource.get.v1") {
    request.url = request.url.replace("{agent_id}", encodeURIComponent(CURRENT_ASSISTANT_CORE_ID));
    return request;
  }
  if (id === "ak.open.realm_authority_bundle.read.resolve.v1") {
    request.postData = { realm_id: DEMO_REALM, nonce: Buffer.alloc(32, 2).toString("base64url") }; return request;
  }
  request.url = request.url.replace("{realm_id}", encodeURIComponent(DEMO_REALM));
  return request;
}
