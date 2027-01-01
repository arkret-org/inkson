import { expect, type Page, type Route, type Request as PlaywrightRequest, type Response as PlaywrightResponse } from "@playwright/test";
import { spawnSync } from "node:child_process";
import { Buffer } from "node:buffer";
import { createHash, createPublicKey, randomUUID, verify } from "node:crypto";
import { closeSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { hasPendingRealmCreate } from "./pendingCreator";
import { remainingOperationMock } from "./mockRemainingOperations";
import { nativeReadReplay } from "./mockNativeReadEvidence";
import {
  currentHttpDescribeCapabilities,
  DIRECTORY_PUBLIC_READ_BUNDLE,
  PRINCIPAL_HTTP_CORE_BUNDLE,
} from "./currentDescribeCapabilities";

const DEMO_FRONTIER_EVENT = "ak:event:Ad0EZUHcfLJv92Of4w-RJec6fkNlWP11fsQAQ4dqUOHS";
// These are the exact serialized bytes handed to this request's fulfillment,
// not an assertion that the client has verified or installed the cut.
const deliveredAccountBodies = new WeakMap<PlaywrightRequest, Promise<string>>();

export async function deliveredMockAccountBody(response: PlaywrightResponse): Promise<string> {
  const request = response.request();
  if (request.method() !== "POST"
    || new URL(request.url()).pathname !== "/_arkret/self/account/subscribe"
    || response.status() !== 200
    || response.headers()["content-type"]?.split(";")[0].trim().toLowerCase() !== "application/x-ndjson") {
    throw new Error("Account cut observation requires its exact successful NDJSON response");
  }
  const delivered = deliveredAccountBodies.get(request);
  if (!delivered) throw new Error("Account cut observation has no matching fulfilled mock request");
  return delivered;
}

export function observeSuccessfulSignerQueries(page: Page): (eventId: string) => boolean {
  const eventIds = new Set<string>();
  page.on("response", response => {
    if (response.request().method() !== "POST" || response.status() !== 200
      || new URL(response.url()).pathname !== "/_arkret/self/signer-keys/resolve") return;
    const queries = response.request().postDataJSON()?.queries;
    if (!Array.isArray(queries)) return;
    for (const query of queries) {
      const eventId = query?.committed_event_ref?.event_id;
      if (typeof eventId === "string") eventIds.add(eventId);
    }
  });
  return eventId => eventIds.has(eventId);
}
const DIRECT_BOB_REALM =
  "ak:realm:AUEAoXMJeJWBETvkqm7gk4imduk7g-l8bim19OPFQDaO";
const DIRECT_BOB_STRAND =
  "ak:strand:Ae9PN2rTd0Dojs9yS8iLnfheJtjSEZ3mgDDyONpztHUd";
export const DIRECT_BOB_HELPER_REALM =
  "ak:realm:Ab8b2glgQEo48OSA-g8P4SfHSFLwgN1jG8Jv-AlcdVnI";
export const DIRECT_BOB_HELPER_STRAND =
  "ak:strand:AQAG6N7vDa1nxssksTCIdqNm-FTDJoKuBrHIclJ7FBy0";
const DIRECT_OWN_AGENT_REALM =
  "ak:realm:AbhO_nhWEZ7jojF3JULUGyzIUTiHNshUWblbkJCr7NbP";
const DIRECT_OWN_AGENT_STRAND =
  "ak:strand:ASy992JMe_xzh5pluAqo5YuyCnAfDdFni4lmeHQldlUM";
const eventIdForDerivedId = (id: string, prefix: string): string => {
  if (!id.startsWith(prefix)) {
    throw new Error(`expected ${prefix} Event-derived id, got ${id}`);
  }
  return `ak:event:${id.slice(prefix.length)}`;
};
const mockCommitId = (value: unknown): string => {
  const digest = createHash("sha256").update(JSON.stringify(value)).digest();
  // The suite byte and all digest octets form one canonical identifier token.
  const token = Buffer.concat([Buffer.from([0x01]), digest]);
  return `ak:stream_commit:${token.toString("base64url")}`;
};
const mockMlsGroupId = (scope: string): string =>
  createHash("sha256").update(`ak.mls.group_id.v1\0${scope}`).digest("base64url");
const DEMO_BLOB_REF =
  "ak:blob:AUMc7WkWoqIaFW44cBr-VbvX-Ilp-7_FbX_gmdR_JlRg";
const DEMO_AVATAR_PNG_BASE64 =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
type SpaceContainerProjection = {
  space_id: string;
  realm_id: string;
  kind: string;
  title: string;
  state: string;
  rank?: string;
  parent_space_id?: string;
};

type StrandProjection = {
  strand_id: string;
  realm_id: string;
  title?: string;
  summary?: string;
  state: string;
  board_space_id?: string;
  list_space_id?: string;
  rank?: string;
  assigned_to_relations?: Array<{
    relation_id: string;
    actor_id: {
      kind: "account";
      account_id: { principal_id: string; station_id: string };
    };
  }>;
  fields?: Record<string, unknown>;
};

class MockAccountContinuation {
  private readonly issued = new Map<string, { scope: string; cut: string }>();

  accepts(after: string, scope: string, replaceFilter: boolean): boolean {
    const previous = this.issued.get(after);
    return previous !== undefined && (replaceFilter || previous.scope === scope);
  }

  deliver(after: string | null, scope: string, cut: string) {
    const previous = after === null ? undefined : this.issued.get(after);
    if (previous?.scope === scope && previous.cut === cut) {
      return { cursor: after!, changed: false };
    }
    // A handle names only a sent cut; authority remains in the native carriers.
    const cursor = `ak:cursor:e2e-2-${randomUUID()}`;
    this.issued.set(cursor, { scope, cut });
    return { cursor, changed: true };
  }
}

type MockArkretApiOptions = {
  initialAccountDataEvents?: Array<Record<string, any>>;
  nativeReadEvidence?: boolean;
  accountPrincipalId?: string;
  primaryHandle?: string | null;
  directoryPrimaryHandle?: string | null;
  currentDeviceId?: string;
  currentDeviceSigningSeedB64url?: string;
  accountDevices?: MockAccountDevice[];
  includeDemoRealms?: boolean;
  includeLowFloorRealm?: boolean;
  includePrincipalControlRealm?: boolean;
  includeUnkeyedAgent?: boolean;
  preseedRecoveryMaterial?: boolean;
  seedDefaultActiveAgent?: boolean;
  assistantKeyBinding?: "missing" | "mismatched";
  emptyBoard?: boolean;
  encryptedDemoRealm?: boolean;
  demoNotification?: boolean;
  demoEventRedaction?: () => boolean;
  demoSearchPolicy?: () => boolean;
  observeAccountSubscribe?: (body: string, url: URL) => void;
  invitePreview?: "disclosed" | "restricted" | "retry_once";
  beforeInvitePreviewResponse?: (page: Page) => Promise<void>;
  contactRequestOutcome?: "failed" | "tampered";
  contactCeremony?: Record<string, any>;
  includeDemoContacts?: boolean;
  deviceProjectionValidityMs?: number;
  deviceAuthorizationValidityMs?: number;
};

export type MockWatchTarget = { realmId: string; strandId: string };

// Scheduling belongs to the test harness. All successful response bodies are
// still built from the original SDK-verified Realm fixture before waiting.
class MockWatchReads {
  private readonly gates = new Map<string, Array<{ enter(): void; wait: Promise<void> }>>();
  private readonly failures = new Map<string, Array<{ status: number; code: string }>>();
  private readonly counts = new Map<string, number>();

  private key(target: MockWatchTarget) { return JSON.stringify([target.realmId, target.strandId]); }

  holdNext(target: MockWatchTarget) {
    let enter!: () => void;
    let release!: () => void;
    const entered = new Promise<void>(resolve => { enter = resolve; });
    const wait = new Promise<void>(resolve => { release = resolve; });
    const key = this.key(target);
    const gates = this.gates.get(key) ?? [];
    gates.push({ enter, wait });
    this.gates.set(key, gates);
    return { entered, release };
  }

  failNext(target: MockWatchTarget, status: number, code: string) {
    const descriptor = watchReadErrorDescriptor(code);
    if (descriptor.http_status !== status) throw new Error("watch failure status differs from its registered code");
    const key = this.key(target);
    const failures = this.failures.get(key) ?? [];
    failures.push({ status, code });
    this.failures.set(key, failures);
  }

  count(target: MockWatchTarget) { return this.counts.get(this.key(target)) ?? 0; }

  begin(target: MockWatchTarget) {
    const key = this.key(target);
    this.counts.set(key, this.count(target) + 1);
    const gate = this.gates.get(key)?.shift();
    const failure = this.failures.get(key)?.shift();
    return { gate, failure };
  }
}

type MockAccountDevice = {
  device_id: string;
  status?:
    | "active"
    | "revoked"
    | "expired"
    | "generation_fenced"
    | "conflicted";
  display_name?: string | null;
  authorized_at?: string | null;
  revoked_at?: string | null;
  verification_state?: "verified" | "unresolved" | "stale";
};

type InksonWireCommand =
  | "canonical-json"
  | "did-key-from-seed"
  | "sha256-canonical-json"
  | "service-resolution"
  | "service-document"
  | "mock-ice-config"
  | "mock-push-register"
  | "mock-push-unregister"
  | "mock-pairing-create"
  | "mock-agent-provision-verify"
  | "mock-operation-request"
  | "direct-conversation-pair-key"
  | "principal-locator"
  | "validate-mock-response"
  | "contact-request-commit"
  | "contact-request-sign"
  | "contact-ceremony-fixture"
  | "contact-ceremony-verify"
  | "contact-ceremony-operation"
  | "contact-request-verify"
  | "mock-realm-fixture"
  | "mock-realm-verify"
  | "mock-realm-authority-bundle"
  | "mock-realm-authority-bundle-for-request"
  | "mock-operation-verify"
  | "mock-account-data-value"
  | "mock-current-principal"
  | "mock-realm-scan"
  | "mock-realm-streams"
  | "mock-mimi-directory"
  | "mock-exact-current"
  | "mock-realm-signer-keys"
  | "mock-realm-list"
  | "mock-realm-submit";
type InksonWireCanonicalJson = { canonical: string };
type InksonWireDigest = { digest: string };

type MockOperationInventoryRow = {
  method: string;
  path_template: string;
  operation_id: string;
  request?: { schema_ref: string | null };
  parameters?: Array<{ in: string; name: string; required: boolean }>;
  responses: Record<string, {
    schema_ref: string | null;
    schema_combination?: string | null;
    schema_alternatives?: string[];
    content?: Record<string, { schema_ref: string | null; binary: boolean }>;
    headers?: Record<string, { required: boolean; schema: Record<string, any> }>;
  }>;
};

type StaticMockResponseFixture = {
  operation_id: string;
  status: number;
  value: unknown;
};

type RealmGenesisFixture = {
  realm_id: string;
  accepted_events: Array<Record<string, unknown>>;
};

const inksonRepoRoot = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
);
const mockOperationInventory = (
  JSON.parse(
    readFileSync(
      resolve(
        dirname(fileURLToPath(import.meta.url)),
        "mock-operation-inventory.json",
      ),
      "utf8",
    ),
  ) as { operations: MockOperationInventoryRow[] }
).operations.map((operation) => ({
  ...operation,
  pathPattern: new RegExp(
    `^${operation.path_template
      .split(/(\{[^}]+\})/)
      .map((part) =>
        part.startsWith("{")
          ? "[^/]+"
          : part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"),
      )
      .join("")}$`,
  ),
}));
const validatedMockResponses = new Set<string>();
const snapshotReadOperations = new Set([
  "ak.self.realm_state_snapshot.head.read.resolve.v1",
  "ak.self.realm_state_snapshot.resource.get.v1",
]);
type MockErrorDescriptor = {
  code: string;
  default_recovery_class: string;
  reason_code?: string;
  http_status: number;
  type_uri: string;
  title: string;
  status: string;
};
// The SDK exposes these descriptors in Rust, but the existing wire CLI only
// exposes schema validation. Read the normative metadata once, without copying
// its status/type/title table or adding another Rust command.
const mockErrorRegistryRoot = resolve(inksonRepoRoot, "..", "arkret", "spec", "v1", "artifacts", "registry");
const mockErrorRegistry = JSON.parse(readFileSync(resolve(mockErrorRegistryRoot, "error-code-registry.json"), "utf8")) as {
  codes: MockErrorDescriptor[];
  reason_codes: Array<{ code: string; status: string; problem_code?: string;
    response_status?: number; default_recovery_class?: string; applies_to: string[] }>;
};
const mockOperationErrorMapping = JSON.parse(readFileSync(resolve(mockErrorRegistryRoot, "operations-error-mapping.json"), "utf8")) as {
  rules: { universal_codes: string };
  operations: Array<{ operation: string; operation_specific: string[] }>;
};
const universalMockErrorCodes = new Set(
  mockOperationErrorMapping.rules.universal_codes.split("any of: ")[1]?.split(". These ")[0]?.split(", ") ?? [],
);
if (!universalMockErrorCodes.size) throw new Error("universal error contract could not be resolved");

function activeMockErrorDescriptor(code: string): MockErrorDescriptor {
  const matches = mockErrorRegistry.codes.filter((entry) => entry.code === code && entry.status === "active");
  if (matches.length !== 1) throw new Error(`${code} must resolve to one active error registry descriptor`);
  return matches[0];
}
function reasonDescriptor(reason: string): MockErrorDescriptor {
  const projection = mockErrorRegistry.reason_codes.find(entry =>
    entry.code === reason && entry.status === "active" && entry.applies_to.includes("http"));
  if (!projection?.problem_code || !projection.response_status || !projection.default_recovery_class) {
    throw new Error("mock reason_code must have an active HTTP projection");
  }
  return {
    ...activeMockErrorDescriptor(projection.problem_code),
    reason_code: reason, http_status: projection.response_status,
    default_recovery_class: projection.default_recovery_class,
  };
}

function mockProblemFields(descriptor: MockErrorDescriptor) {
  return {
    type: descriptor.type_uri, title: descriptor.title, status: descriptor.http_status,
    recovery_class: descriptor.default_recovery_class,
    ...(descriptor.reason_code ? { reason_code: descriptor.reason_code } : {}),
  };
}

const snapshotUnavailableDescriptor = (() => {
  const descriptor = reasonDescriptor("realm_state_snapshot_unavailable");
  for (const operationId of snapshotReadOperations) {
    const operations = mockOperationErrorMapping.operations.filter((operation) => operation.operation === operationId);
    if (operations.length !== 1 || !operations[0].operation_specific.includes(descriptor.reason_code!)) {
      throw new Error(`snapshot unavailable is not registered for ${operationId}`);
    }
  }
  return descriptor;
})();
const streamScanOperationId = "ak.self.committed_event.read.scan.v1";
const watchReadOperationId = "ak.self.current_state.read.exact.v1";
const realmStreamsOperationId = "ak.self.realm_stream.read.list.v1";
const realmStreamsNotFoundDescriptor = (() => {
  const descriptor = activeMockErrorDescriptor("not_found");
  const operations = mockOperationErrorMapping.operations.filter(operation => operation.operation === realmStreamsOperationId);
  // client-sync section 4.1 and the operation's error mapping require the
  // same non-enumerating not_found for absent and invisible Realms.
  if (operations.length !== 1) throw new Error("Realm stream enumeration must have one current error mapping");
  return descriptor;
})();
const watchPreconditionDescriptor = (() => {
  const descriptor = activeMockErrorDescriptor("failed_precondition");
  const operations = mockOperationErrorMapping.operations.filter(operation => operation.operation === "ak.self.events.command.submit.v1");
  if (operations.length !== 1 || !operations[0].operation_specific.includes(descriptor.code)) {
    throw new Error("Watch CAS refusal must be registered for self Event submission");
  }
  return descriptor;
})();
function watchReadErrorDescriptor(code: string): MockErrorDescriptor {
  const descriptor = code === "revision_unavailable" ? reasonDescriptor(code) : activeMockErrorDescriptor(code);
  const operations = mockOperationErrorMapping.operations.filter(operation => operation.operation === watchReadOperationId);
  // strand-and-message §8.3 mandates these exact current-read failures in
  // addition to the protected-operation failure surface.
  if (operations.length !== 1 || !(universalMockErrorCodes.has(code)
    || operations[0].operation_specific.includes(code)
)) {
    throw new Error(`${code} is outside the exact self watch read failure surface`);
  }
  return descriptor;
}
const committedEventNotFoundDescriptor = (() => {
  const descriptor = activeMockErrorDescriptor("not_found");
  const operationId = "ak.self.committed_event.resource.get.v1";
  const operations = mockOperationErrorMapping.operations.filter(operation => operation.operation === operationId);
  if (operations.length !== 1 || !operations[0].operation_specific.includes(descriptor.code)) {
    throw new Error(`committed Event not_found is not registered for ${operationId}`);
  }
  return descriptor;
})();
const streamScanNotFoundDescriptor = (() => {
  const descriptor = activeMockErrorDescriptor("not_found");
  const operations = mockOperationErrorMapping.operations.filter(operation => operation.operation === streamScanOperationId);
  if (operations.length !== 1 || !operations[0].operation_specific.includes(descriptor.code)) {
    throw new Error(`stream scan not_found is not registered for ${streamScanOperationId}`);
  }
  return descriptor;
})();
const streamScanCapabilityDeniedDescriptor = (() => {
  const descriptor = activeMockErrorDescriptor("capability_denied");
  const operations = mockOperationErrorMapping.operations.filter((operation) => operation.operation === streamScanOperationId);
  if (operations.length !== 1 || !universalMockErrorCodes.has(descriptor.code)) {
    throw new Error(`stream scan capability denial is not registered for ${streamScanOperationId}`);
  }
  return descriptor;
})();
const currentPrincipalServiceResolution = inksonWire<Record<string, any>>(
  "service-resolution",
  {},
);
export const CURRENT_STATION_ID = String(currentPrincipalServiceResolution.service_id);
export const CURRENT_STATION_DID = String(currentPrincipalServiceResolution.normalized_did_document.did);
const currentDirectoryServiceResolution = inksonWire<Record<string, any>>(
  "service-resolution",
  { service_kind: "directory_service" },
);
const currentDirectoryDid = String(currentDirectoryServiceResolution.normalized_did_document.did);
const currentDirectoryDocument = inksonWire<Record<string, unknown>>(
  "service-document",
  { service_kind: "directory_service" },
);
type NativeRealmFixture = {
  snapshot: Record<string, any>;
  committed_events: Array<{ commit: Record<string, any>; event: Record<string, any> }>;
  signer_facts: Array<Record<string, any>>;
  source_create: Record<string, any>;
  source_authorization: Record<string, any>;
  identity: { endpoint_auth_bundle: Record<string, any>; did: string; account_id: { principal_id: string; station_id: string }; principal_control_realm_id: string; document: Record<string, any>; inception_log_entry: Record<string, any>; resolution: Record<string, any> };
  invite_recipient?: { identity: NativeRealmFixture["identity"]; source_create: Record<string, any>; source_authorization: Record<string, any> };
  account_entry: Record<string, any>;
  ids: Record<string, string>;
  public_blobs?: Record<string, string>;
  notification_deltas?: Array<Record<string, unknown>>;
  managed_agent: {
    did: string;
    account_id: { principal_id: string; station_id: string };
    principal_control_realm_id: string;
    requested_scope: Record<string, any>;
    genesis: { event: Record<string, any>; commit: Record<string, any> };
    runtime_authorization: { event: Record<string, any>; commit: Record<string, any> };
    provision: { event: Record<string, any>; commit: Record<string, any> };
  };
};
const nativeRealm = (
  salt: number, title: string, board = false, empty_board = false,
  encrypted = false, demo_notification = false, demo_event_redaction = false,
  demo_search_policy?: Record<string, unknown>,
) => inksonWire<NativeRealmFixture>("mock-realm-fixture", {
  salt, title, board, empty_board, encrypted, demo_notification, demo_event_redaction,
  ...(demo_search_policy ? { demo_search_policy } : {}),
});
const DEMO_REALM_FIXTURE = nativeRealm(9, "Arkret Demo Realm", true);
const INVITED_NATIVE_FIXTURE = inksonWire<NativeRealmFixture>("mock-realm-fixture", {
  salt: 10, title: "Invited Realm", directed_invite: true,
});
export const DEMO_INVITE_ID = INVITED_NATIVE_FIXTURE.ids.invite;
export const BOB_ACCOUNT_ID = INVITED_NATIVE_FIXTURE.identity.account_id;
export const BOB_HELPER_ACCOUNT_ID = INVITED_NATIVE_FIXTURE.managed_agent.account_id;
if (!DEMO_INVITE_ID) throw new Error("directed Invite fixture omits its accepted InviteCreate ID");
const CHILD_REALM_FIXTURE = nativeRealm(11, "Launch Realm");
const GRANDCHILD_REALM_FIXTURE = nativeRealm(12, "Launch Deep Realm");
const LOW_FLOOR_REALM_FIXTURE = nativeRealm(13, "Low floor fixture Realm");
export const CURRENT_PRINCIPAL_DID = DEMO_REALM_FIXTURE.identity.did;
export const CURRENT_PRINCIPAL_CORE_ID = DEMO_REALM_FIXTURE.identity.account_id.principal_id;
export const CURRENT_ACCOUNT_ID = DEMO_REALM_FIXTURE.identity.account_id;
export const CURRENT_ACCOUNT_ACTOR_ID = { kind: "account", account_id: CURRENT_ACCOUNT_ID };
export const CURRENT_ACCOUNT_RESOLUTION = DEMO_REALM_FIXTURE.identity.resolution;
export const CURRENT_ASSISTANT_DID = DEMO_REALM_FIXTURE.managed_agent.did;
export const CURRENT_ASSISTANT_CORE_ID = DEMO_REALM_FIXTURE.managed_agent.account_id.principal_id;
export const CURRENT_ASSISTANT_ACCOUNT_ID = DEMO_REALM_FIXTURE.managed_agent.account_id;
export const CURRENT_ASSISTANT_PCR = DEMO_REALM_FIXTURE.managed_agent.principal_control_realm_id;
export const PRINCIPAL_CONTROL_REALM = DEMO_REALM_FIXTURE.identity.principal_control_realm_id;
export const DEMO_REALM = String(DEMO_REALM_FIXTURE.snapshot.manifest.realm_id);
export const INVITED_REALM = String(INVITED_NATIVE_FIXTURE.snapshot.manifest.realm_id);
export const DEMO_PARENT_MEMBERSHIP_REVISION = DEMO_REALM_FIXTURE.snapshot.page.entries.find(
  (row: any) => row.selector.kind === "member_state" &&
    canonicalJson(row.selector.actor_id) === canonicalJson(CURRENT_ACCOUNT_ACTOR_ID),
)!.revision;
const CHILD_REALM = String(CHILD_REALM_FIXTURE.snapshot.manifest.realm_id);
const GRANDCHILD_REALM = String(GRANDCHILD_REALM_FIXTURE.snapshot.manifest.realm_id);
const LOW_FLOOR_REALM = String(LOW_FLOOR_REALM_FIXTURE.snapshot.manifest.realm_id);
export const DEMO_BOARD_SPACE = DEMO_REALM_FIXTURE.ids.board;
const DEMO_SECOND_BOARD_SPACE = DEMO_REALM_FIXTURE.ids.second_board;
const DEMO_TODO_LIST = DEMO_REALM_FIXTURE.ids.todo;
const DEMO_PROGRESS_LIST = DEMO_REALM_FIXTURE.ids.progress;
const DEMO_DONE_LIST = DEMO_REALM_FIXTURE.ids.done;
const DEMO_SECOND_LIST = DEMO_REALM_FIXTURE.ids.second_list;
const DEMO_STRAND_LEGAL_REVIEW = DEMO_REALM_FIXTURE.ids.review;
const DEMO_STRAND_ONBOARDING_COPY = DEMO_REALM_FIXTURE.ids.scope;
const DEMO_STRAND_SECURITY_SIGNOFF = DEMO_REALM_FIXTURE.ids.security;
const DEMO_STRAND_SECONDARY_CARD = DEMO_REALM_FIXTURE.ids.secondary;
const INVITED_REALM_FIXTURE: RealmGenesisFixture = { realm_id: String(INVITED_NATIVE_FIXTURE.snapshot.manifest.realm_id), accepted_events: INVITED_NATIVE_FIXTURE.committed_events.map(full => full.event) };

export function nativeSignerRecipientMatches(
  fixture: Pick<NativeRealmFixture, "identity" | "invite_recipient">,
  recipient: unknown,
): boolean {
  const expected = fixture.invite_recipient?.identity.account_id ?? fixture.identity.account_id;
  return recipient !== undefined && canonicalJson(recipient) === canonicalJson(expected);
}


export const GATE_LOGOUT_FIXTURE = Object.freeze({
  operation: "ak.gate.account.command.logout.v1",
  url: "https://auth.local.host/_arkret/gate/account/logout",
  grant: Buffer.alloc(32, 0x73).toString("base64url"),
  // The session harness's zero-seed DPoP holder differs from its event signer.
  publicKey: "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik",
});

export const PRESEEDED_BACKUP_UNLOCK_FIXTURE = Object.freeze({
  operation: "ak.self.keys.backup.unlock_challenge.command.issue.v1",
  url: "https://local.host/_arkret/self/keys/backups/ak:backup:019a6aa0-0000-7000-8000-000000000002/unlock-challenges",
  backupId: "ak:backup:019a6aa0-0000-7000-8000-000000000002",
  requestSchema: "schemas/keys-operations.schema.json#/$defs/keys_backups_issue_unlock_challenge_request_body",
});

export const ACTOR_PROFILE_UNAVAILABLE_FIXTURE = Object.freeze({
  operation: "ak.self.actor_profile.read.resolve.v1",
  url: "https://local.host/_arkret/self/actor-profiles/resolve",
  requestSchema: "schemas/actor-profile-operations.schema.json#/$defs/resolve_request_body",
});

function validateFixtureDpopRequest(route: Route, fixture: { operation: string; url: string }): unknown {
  const request = route.request();
  const headers = request.headers();
  function require(condition: unknown, reason: string): asserts condition {
    if (!condition) throw new Error(`mock DPoP fixture rejects ${reason}`);
  }
  require(request.method() === "POST", "method");
  require(request.url() === fixture.url, "authority URL");
  require(mockOperationForRequest(request.method(), new URL(request.url()).pathname).operation_id === fixture.operation, "operation binding");
  require(headers.authorization === `DPoP ${GATE_LOGOUT_FIXTURE.grant}`, "grant");
  require(headers["content-type"]?.split(";", 1)[0].trim().toLowerCase() === "application/json", "request media type");
  const rawBody = request.postData();
  require(rawBody !== null, "missing request body");
  const body: unknown = JSON.parse(rawBody);
  const parts = (headers.dpop ?? "").split(".");
  require(parts.length === 3, "compact DPoP proof");
  const decode = (part: string) => {
    require(/^[A-Za-z0-9_-]+$/.test(part), "base64url proof segment");
    const bytes = Buffer.from(part, "base64url");
    require(bytes.toString("base64url") === part, "noncanonical base64url proof segment");
    return bytes;
  };
  const object = (part: string): Record<string, unknown> => {
    const value: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(decode(part)));
    require(value !== null && typeof value === "object" && !Array.isArray(value), "proof JSON object");
    return value as Record<string, unknown>;
  };
  const header = object(parts[0]);
  require(Object.keys(header).sort().join(",") === "alg,jwk,typ", "protected header fields");
  require(header.typ === "dpop+jwt" && header.alg === "Ed25519", "protected header algorithm/type");
  require(header.jwk !== null && typeof header.jwk === "object" && !Array.isArray(header.jwk), "public JWK");
  const jwk = header.jwk as Record<string, unknown>;
  require(Object.keys(jwk).sort().join(",") === "crv,kty,x", "public JWK fields");
  require(jwk.kty === "OKP" && jwk.crv === "Ed25519" && jwk.x === GATE_LOGOUT_FIXTURE.publicKey, "registered DPoP holder");
  const signature = decode(parts[2]);
  require(signature.length === 64, "Ed25519 signature length");
  require(verify(null, Buffer.from(`${parts[0]}.${parts[1]}`), createPublicKey({ key: jwk, format: "jwk" }), signature), "Ed25519 signature");
  const claims = object(parts[1]);
  require(Object.keys(claims).sort().join(",") === "ath,htm,htu,iat,jti", "proof claims");
  require(claims.htm === "POST" && claims.htu === fixture.url, "proof method/target");
  require(claims.ath === createHash("sha256").update(GATE_LOGOUT_FIXTURE.grant).digest("base64url"), "proof token hash");
  require(typeof claims.iat === "number" && Number.isSafeInteger(claims.iat) && Math.abs(Date.now() / 1000 - claims.iat) < 60, "proof freshness");
  require(typeof claims.jti === "string" && claims.jti.trim().length > 0, "proof identifier");
  return body;
}

function validateGateLogoutRequest(route: Route) {
  const body = validateFixtureDpopRequest(route, GATE_LOGOUT_FIXTURE);
  if (body === null || typeof body !== "object" || Array.isArray(body) || Object.keys(body).length !== 0) {
    throw new Error("mock account logout rejects nonempty or missing request object");
  }
}

function canonicalJson(value: unknown): string {
  assertJsonTransportable(value, "$");
  return inksonWire<InksonWireCanonicalJson>("canonical-json", { value })
    .canonical;
}

function canonicalSha256(value: unknown) {
  assertJsonTransportable(value, "$");
  return inksonWire<InksonWireDigest>("sha256-canonical-json", { value })
    .digest;
}

class InksonWireFailure extends Error {
  constructor(readonly command: InksonWireCommand, readonly status: number | null, stderr: string) {
    super(`inkson-wire ${command} failed with exit ${status}:\n${stderr}`);
  }
}

export function inksonWire<T>(command: InksonWireCommand, input: unknown): T {
  const binary = process.env.INKSON_WIRE_BIN;
  const directory = mkdtempSync(join(tmpdir(), "inkson-wire-input-"));
  let inputFd: number | undefined;
  try {
    const path = join(directory, "input.json");
    // A regular file has a deterministic EOF even when the browser worker is
    // synchronously waiting for a native fixture to consume its complete stdin.
    writeFileSync(path, JSON.stringify(input), { mode: 0o600 });
    inputFd = openSync(path, "r");
    const result = spawnSync(
      binary ?? "cargo",
      binary
        ? [command]
        : [
            "run",
            "--quiet",
            "--profile",
            "joint-e2e",
            "--package",
            "inkson-wire-tool",
            "--features",
            "spec-conformance",
            "--bin",
            "inkson-wire",
            "--",
            command,
          ],
      {
        cwd: inksonRepoRoot,
        encoding: "utf8",
        stdio: [inputFd, "pipe", "pipe"],
        maxBuffer: 10 * 1024 * 1024,
        // A prebuilt fixture must also yield control back to Playwright on error.
        // Cargo fallback keeps its normal build window.
        ...(binary ? { timeout: 60_000 } : {}),
      },
    );
    if (result.error) {
      throw result.error;
    }
    if (result.status !== 0) {
      throw new InksonWireFailure(command, result.status, result.stderr);
    }
    return JSON.parse(result.stdout.trim()) as T;
  } finally {
    if (inputFd !== undefined) closeSync(inputFd);
    rmSync(directory, { recursive: true, force: true });
  }
}

export function mockOperationForRequest(method: string, pathname: string) {
  const pathMatches = mockOperationInventory.filter(operation =>
    operation.method === method.toUpperCase() && operation.pathPattern.test(pathname));
  const literalMatches = pathMatches.filter(operation => operation.path_template === pathname);
  const matches = literalMatches.length ? literalMatches : pathMatches;
  if (matches.length !== 1) throw new Error(`mock route ${method} ${pathname} resolves to ${matches.length} embedded OpenAPI operations`);
  return matches[0];
}

function validateMockResponse(route: Route, status: number, value?: unknown, contentType = "application/json") {
  const request = route.request();
  const pathname = new URL(request.url()).pathname;
  if (!pathname.startsWith("/_arkret/")) return;
  validateMockResponseForOperation(mockOperationForRequest(request.method(), pathname), status, value, contentType);
}

const guardedRoutes = new WeakMap<Route, Route>();
const guardedSurfaces = new WeakSet<object>();

function installMockResponseGate(page: Page) {
  for (const surface of [page, page.context()]) {
    if (guardedSurfaces.has(surface)) continue;
    guardedSurfaces.add(surface);
    const originalRoute = surface.route.bind(surface);
    const handlers = new WeakMap<Function, Function>();
    surface.route = ((pattern: any, handler: any, options?: any) => {
      let guarded = handlers.get(handler);
      if (!guarded) {
        guarded = (candidate: Route, request: any) => handler(guardMockRoute(candidate), request);
        handlers.set(handler, guarded);
      }
      return originalRoute(pattern, guarded, options);
    }) as typeof surface.route;
    if (typeof surface.unroute === "function") {
      const originalUnroute = surface.unroute.bind(surface);
      surface.unroute = ((pattern: any, handler?: any) => originalUnroute(pattern, handler ? handlers.get(handler) ?? handler : undefined)) as typeof surface.unroute;
    }
  }
}

export function guardMockRoute(route: Route): Route {
  const existing = guardedRoutes.get(route);
  if (existing) return existing;
  const guarded = new Proxy(route, {
    get(target, property) {
      if (property === "fulfill") return async (response: Parameters<Route["fulfill"]>[0]) => {
        const request = target.request();
        const pathname = new URL(request.url()).pathname;
        if (pathname.startsWith("/_arkret/")) {
          const operation = mockOperationForRequest(request.method(), pathname);
          validateMockTransportResponse(operation, response);
        }
        return target.fulfill(response);
      };
      const value = Reflect.get(target, property);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  guardedRoutes.set(route, guarded);
  guardedRoutes.set(guarded, guarded);
  return guarded;
}

export function validateMockTransportResponse(operation: MockOperationInventoryRow, response: Parameters<Route["fulfill"]>[0]) {
  const status = response.status ?? 200;
  const headers = Object.fromEntries(Object.entries(response.headers ?? {}).map(([name, value]) => [name.toLowerCase(), value]));
  const mediaType = (response.contentType ?? headers["content-type"] ?? (response.json !== undefined ? "application/json" : "")).split(";", 1)[0].trim().toLowerCase();
  if (response.contentType && headers["content-type"] && response.contentType.toLowerCase() !== headers["content-type"].toLowerCase()) throw new Error("mock response violates conflicting Content-Type declarations");
  if (!headers["content-type"] && (response.contentType || response.json !== undefined)) {
    headers["content-type"] = response.contentType ?? "application/json";
  }
  if (response.path !== undefined || response.response !== undefined) throw new Error("mock response violates uninspected file/APIResponse body");
  if (response.body !== undefined && response.json !== undefined) throw new Error("mock response violates ambiguous body/json fields");
  const contract = operation.responses[String(status)] ?? operation.responses.default;
  // invite-addressing section 5 requires this even though Header Objects are
  // optional by default in OpenAPI. A bearer secret must never be cached.
  if (status === 200 && operation.operation_id === "ak.self.invite_locator.command.issue.v1"
      && headers["cache-control"] !== "private, no-store") throw new Error("mock response violates locator Cache-Control contract");
  for (const [name, header] of Object.entries(contract?.headers ?? {})) {
    const value = headers[name];
    if (value === undefined) {
      if (header.required) throw new Error(`mock response violates required header ${name}`);
      continue;
    }
    const schema = header.schema;
    const supported = new Set(["type", "$ref", "const", "enum", "pattern", "minLength", "maxLength", "minimum", "maximum", "description", "title", "default"]);
    if (Object.keys(schema).some(key => !supported.has(key) && !key.startsWith("x-"))) throw new Error(`mock response violates unsupported header constraint for ${name}`);
    if (schema.type === "integer") {
      if (!/^(0|[1-9][0-9]*)$/.test(value)) throw new Error(`mock response violates header ${name} integer`);
      const number = Number(value);
      if (!Number.isSafeInteger(number) || (schema.minimum !== undefined && number < schema.minimum) || (schema.maximum !== undefined && number > schema.maximum)) throw new Error(`mock response violates header ${name} integer bounds`);
    } else if (schema.type && schema.type !== "string") throw new Error(`mock response violates unsupported header type for ${name}`);
    if (schema.minLength !== undefined && [...value].length < schema.minLength) throw new Error(`mock response violates header ${name} minLength`);
    if (schema.maxLength !== undefined && [...value].length > schema.maxLength) throw new Error(`mock response violates header ${name} maxLength`);
    if (schema.const !== undefined && value !== schema.const) throw new Error(`mock response violates header ${name} const`);
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) throw new Error(`mock response violates header ${name} pattern`);
    if (schema.enum && !schema.enum.includes(value)) throw new Error(`mock response violates header ${name} enum`);
    if (schema.$ref) {
      const reference = String(schema.$ref);
      if (!reference.startsWith("../schemas/")) throw new Error(`mock response violates unsupported header schema ${reference}`);
      validateMockSchema(reference.slice(3), value);
    }
  }
  const body = response.json !== undefined ? response.json : response.body;
  if (operation.method === "HEAD") {
    if (body !== undefined && body !== "") throw new Error("mock HEAD response forbids a body");
    if (status >= 400) {
      const mapping = mockOperationErrorMapping.operations.find(entry => entry.operation === operation.operation_id);
      if (!mapping || !mockErrorRegistry.codes.some(entry => entry.status === "active" && entry.http_status === status
        && (universalMockErrorCodes.has(entry.code) || mapping.operation_specific.includes(entry.code)))) throw new Error("mock HEAD response violates operation error status");
    } else if (!contract) throw new Error("mock HEAD response violates undeclared success status");
    return;
  }
  const content = contract?.content ?? {};
  const media = content[mediaType];
  // A downloaded Blob retains its original MIME, including application/json.
  // Its bytes are not an endpoint JSON envelope.
  const binary = Object.values(content).some(entry => entry.binary);
  if (status < 400 && binary && /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/.test(mediaType) && Buffer.isBuffer(body)) return;
  if (status >= 400 || mediaType === "application/json") {
    let value = body;
    if (response.json === undefined && body !== undefined) {
      try { value = JSON.parse(Buffer.isBuffer(body) ? new TextDecoder("utf-8", { fatal: true }).decode(body) : String(body)); }
      catch { throw new Error("mock response violates malformed JSON body"); }
    }
    validateMockResponseForOperation(operation, status, value, mediaType);
    return;
  }
  if (!contract) throw new Error(`mock response violates undeclared status ${status} for ${operation.operation_id}`);
  if (Object.keys(content).length === 0) {
    if (body !== undefined && body !== "") throw new Error(`mock response violates ${operation.operation_id}: forbids a body`);
    return;
  }
  if (mediaType === "application/x-ndjson" && media?.schema_ref) {
    if (typeof body !== "string" || !body.endsWith("\n") || body.trim().length === 0) throw new Error("mock response violates empty or unterminated NDJSON stream");
    for (const line of body.trimEnd().split("\n")) {
      let frame: unknown;
      try { frame = JSON.parse(line); } catch { throw new Error("mock response violates malformed NDJSON frame"); }
      validateMockSchema(media.schema_ref, frame);
    }
    return;
  }
  throw new Error(`mock response violates unsupported media ${mediaType || "<missing>"} for ${operation.operation_id}`);
}

export function validateMockResponseForOperation(
  operation: MockOperationInventoryRow,
  status: number,
  value?: unknown,
  contentType = "application/json",
) {
  // OpenAPI lists the success shapes. These exact registered failures
  // come from the global HTTP Problem contract and its operation error map.
  // Other failures must resolve through the exact operation error mapping.
  if (snapshotReadOperations.has(operation.operation_id) && status === snapshotUnavailableDescriptor.http_status) {
    validateClosedMockProblem(snapshotUnavailableDescriptor, status, value, contentType);
    return;
  }
  if (operation.operation_id === streamScanOperationId && status === streamScanNotFoundDescriptor.http_status) {
    validateClosedMockProblem(streamScanNotFoundDescriptor, status, value, contentType);
    return;
  }
  if (operation.operation_id === streamScanOperationId && status === streamScanCapabilityDeniedDescriptor.http_status) {
    validateClosedMockProblem(streamScanCapabilityDeniedDescriptor, status, value, contentType);
    return;
  }
  if (operation.operation_id === realmStreamsOperationId && status === realmStreamsNotFoundDescriptor.http_status) {
    validateClosedMockProblem(realmStreamsNotFoundDescriptor, status, value, contentType);
    return;
  }
  if (operation.operation_id === watchReadOperationId && status !== 200) {
    const type = (value as Record<string, unknown> | undefined)?.type;
    const descriptor = mockErrorRegistry.codes.find(entry => entry.status === "active" && entry.type_uri === type);
    if (!descriptor) throw new Error("watch read failure must use a registered Problem type");
    const reason = (value as Record<string, unknown>).reason_code;
    validateClosedMockProblem(watchReadErrorDescriptor(typeof reason === "string" ? reason : descriptor.code), status, value, contentType);
    return;
  }
  if (operation.operation_id === "ak.self.events.command.submit.v1"
    && status === watchPreconditionDescriptor.http_status
    && (value as Record<string, unknown> | undefined)?.type === watchPreconditionDescriptor.type_uri) {
    validateClosedMockProblem(watchPreconditionDescriptor, status, value, contentType);
    return;
  }
  const response = operation.responses[String(status)] ?? operation.responses.default;
  if (status >= 400) {
    if (response?.schema_ref) validateMockSchema(response.schema_ref, value);
    if (response && !response.schema_ref) {
      if (!response.schema_alternatives?.length) throw new Error(`mock response violates unsupported declared error contract for ${operation.operation_id}`);
      let accepted = 0;
      for (const reference of response.schema_alternatives) {
        try { validateMockSchema(reference, value); accepted += 1; }
        catch (error) {
          if (!String(error).includes("mock response violates")) throw error;
        }
      }
      if (accepted === 0 || (response.schema_combination === "oneOf" && accepted !== 1)) throw new Error(`mock response violates declared error alternatives for ${operation.operation_id}`);
    }
    const problem = value as Record<string, unknown>;
    const revisionMembers = ["account_data_key", "current_revision", "current_entry"];
    const accountReadMiss = operation.operation_id === "ak.self.account_data.resource.get.v1"
      && problem?.type === "https://arkret.org/problems/not_found";
    const privateCasConflict = operation.operation_id === "ak.self.actor_private_events.command.submit.v1"
      && problem?.type === "https://arkret.org/problems/cas_conflict"
      && revisionMembers.some(key => Object.hasOwn(problem, key));
    const accountRevision = accountReadMiss || privateCasConflict;
    if (accountRevision) {
      const extensions = Object.fromEntries(revisionMembers.filter(key => Object.hasOwn(problem, key)).map(key => [key, problem[key]]));
      validateMockSchema("schemas/account-data-operations.schema.json#/$defs/account_data_revision_problem_extensions", extensions);
    }
    validateRegisteredMockProblem(status, value, contentType, accountRevision ? revisionMembers : []);
    const descriptor = mockErrorRegistry.codes.find(entry => entry.type_uri === problem.type && entry.status === "active")!;
    const mappings = mockOperationErrorMapping.operations.filter(entry => entry.operation === operation.operation_id);
    const registeredReason = typeof problem.reason_code === "string"
      && (universalMockErrorCodes.has(problem.reason_code) || mappings[0]?.operation_specific.includes(problem.reason_code));
    if (problem.reason_code !== undefined && !registeredReason) {
      throw new Error(`reason_code is outside ${operation.operation_id} registered error surface`);
    }
    const keyedConflict = descriptor.code === "duplicate_conflict"
      && operation.operation_id === "ak.self.agent.command.provision.v1"
      && operation.parameters?.some(param => param.in === "header" && param.name === "Idempotency-Key" && param.required);
    if (mappings.length !== 1 || !(keyedConflict || universalMockErrorCodes.has(descriptor.code)
      || mappings[0].operation_specific.includes(descriptor.code)
      || registeredReason)) {
      throw new Error(`mock response violates operation error mapping: ${descriptor.code} is outside ${operation.operation_id} registered error surface`);
    }
    return;
  }
  if (!response) {
    throw new Error(
      `mock route ${operation.operation_id} has no OpenAPI response for status ${status}`,
    );
  }
  if (!response.schema_ref) {
    if (value === undefined) {
      return;
    }
    throw new Error(
      `mock route ${operation.operation_id} status ${status} forbids a JSON body`,
    );
  }
  if (value === undefined) {
    throw new Error(
      `mock route ${operation.operation_id} status ${status} requires a JSON body`,
    );
  }
  if (contentType.split(";", 1)[0].trim().toLowerCase() !== "application/json") throw new Error(`mock response violates JSON media contract for ${operation.operation_id}`);
  assertNoRetiredMockFields(value);
  validateMockSchema(response.schema_ref, value);
}

export function validateRegisteredMockProblem(status: number, value: unknown, contentType: string, ownedMembers: string[] = []) {
  if (contentType !== "application/problem+json") throw new Error("mock response violates Arkret Problem: failures require application/problem+json");
  const problem = value as Record<string, unknown> | undefined;
  if (!problem || typeof problem !== "object" || Array.isArray(problem) || ["error", "errcode", "code", "message", "details", "ok"].some(key => key in problem)) {
    throw new Error("mock response violates Arkret Problem: failures require a flat RFC 9457 Problem without legacy aliases");
  }
  // These mock producers emit a deliberately minimal registered Problem.
  // Extra producer extensions need an owned contract, not the consumer's
  // RFC tolerance for arbitrary extension members.
  const members = new Set(["type", "title", "status", "detail", "instance", "reason_code", "recovery_class", ...ownedMembers]);
  if (Object.keys(problem).some(key => !members.has(key))) throw new Error("mock response violates unregistered producer extension");
  const descriptor = problem.reason_code === undefined
    ? mockErrorRegistry.codes.find(entry => entry.status === "active" && entry.type_uri === problem.type)
    : reasonDescriptor(problem.reason_code as string);
  if (!descriptor || problem.type !== descriptor.type_uri || problem.status !== status
    || descriptor.http_status !== status || problem.title !== descriptor.title
    || problem.recovery_class !== descriptor.default_recovery_class) {
    throw new Error("mock response violates Arkret Problem: status/type/title/recovery must match the active error registry");
  }
  validateMockSchema("schemas/http-problem-details.schema.json", value);
}

function validateClosedMockProblem(descriptor: MockErrorDescriptor, status: number, value: unknown, contentType: string) {
  if (contentType !== "application/problem+json") {
    throw new Error(`${descriptor.code} requires application/problem+json`);
  }
  validateMockSchema("schemas/http-problem-details.schema.json", value);
  const problem = value as Record<string, unknown>;
  if (status !== descriptor.http_status || problem.status !== status || problem.type !== descriptor.type_uri || problem.title !== descriptor.title) {
    throw new Error(`${descriptor.code} status/type/title do not match the error registry`);
  }
  // RFC consumers tolerate unknown extensions. These producers emit only the
  // standard members of their minimal responses.
  if (problem.recovery_class !== descriptor.default_recovery_class || problem.reason_code !== descriptor.reason_code) {
    throw new Error(`${descriptor.code} reason/recovery do not match the error registry`);
  }
  const members = new Set(["type", "title", "status", "detail", "instance", "recovery_class",
    ...(descriptor.reason_code ? ["reason_code"] : [])]);
  if (Object.keys(problem).some((member) => !members.has(member))) {
    throw new Error(`${descriptor.code} producer forbids extension members`);
  }
}

function preflightStaticMockResponses(fixtures: StaticMockResponseFixture[]) {
  for (const fixture of fixtures) {
    const matches = mockOperationInventory.filter(
      (operation) => operation.operation_id === fixture.operation_id,
    );
    if (matches.length !== 1) {
      throw new Error(
        `static mock fixture ${fixture.operation_id} resolves to ${matches.length} embedded OpenAPI operations`,
      );
    }
    validateMockResponseForOperation(matches[0], fixture.status, fixture.value);
  }
}

export function assertNoRetiredMockFields(value: unknown, path = "$"): void {
  if (value === null || typeof value !== "object") {
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) =>
      assertNoRetiredMockFields(item, `${path}[${index}]`),
    );
    return;
  }

  const object = value as Record<string, unknown>;
  for (const key of ["registry_mode", "supported_receipts"]) {
    if (Object.hasOwn(object, key)) {
      throw new Error(`retired mock response field ${path}.${key}`);
    }
  }
  for (const key of ["authentication_metadata", "method_evidence"]) {
    const nested = object[key];
    if (
      nested !== null &&
      typeof nested === "object" &&
      !Array.isArray(nested) &&
      Object.hasOwn(nested, "mode")
    ) {
      throw new Error(`retired mock response field ${path}.${key}.mode`);
    }
  }
  for (const [key, nested] of Object.entries(object)) {
    assertNoRetiredMockFields(nested, `${path}.${key}`);
  }
}

export function validateMockSchema(schemaRef: string, value: unknown) {
  const validationKey = `${schemaRef}\n${JSON.stringify(value)}`;
  if (validatedMockResponses.has(validationKey)) {
    return;
  }
  inksonWire("validate-mock-response", {
    schema_ref: schemaRef,
    value,
  });
  validatedMockResponses.add(validationKey);
}

function assertJsonTransportable(value: unknown, path: string): void {
  if (value === null) {
    return;
  }

  switch (typeof value) {
    case "string":
    case "boolean":
      return;
    case "number":
      if (!Number.isFinite(value) || Object.is(value, -0)) {
        throw new TypeError(`non-JSON number at ${path}: ${value}`);
      }
      return;
    case "object":
      break;
    default:
      throw new TypeError(`non-JSON value at ${path}: ${typeof value}`);
  }

  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      if (item === undefined) {
        throw new TypeError(`non-JSON undefined item at ${path}[${index}]`);
      }
      assertJsonTransportable(item, `${path}[${index}]`);
    });
    return;
  }

  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    throw new TypeError(`non-JSON object at ${path}`);
  }

  for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
    if (item === undefined) {
      throw new TypeError(`non-JSON undefined member at ${path}.${key}`);
    }
    assertJsonTransportable(item, `${path}.${key}`);
  }
}

function didCoreId(value: string): string {
  if (value.startsWith("did:webvh:")) return `ak:did_core:webvh:${value.split(":")[2]}`;
  return value.startsWith("ak:did_core:")
    ? value
    : `ak:did_core:${value.replace(/^did:/, "")}`;
}

function didFromCoreId(value: string): string {
  if (value === CURRENT_ASSISTANT_CORE_ID) return CURRENT_ASSISTANT_DID;
  if (value === CURRENT_PRINCIPAL_CORE_ID) return CURRENT_PRINCIPAL_DID;
  if (value === CURRENT_STATION_ID) return CURRENT_STATION_DID;
  return value.replace(/^ak:did_core:/, "did:");
}

function signedEventDigest(event: Record<string, unknown>) {
  const digestPayload = { ...event };
  delete digestPayload.proofs;
  delete digestPayload.unsigned;
  delete digestPayload.event_id;
  return canonicalSha256(digestPayload);
}

export async function mockArkretApi(
  page: Page,
  options: MockArkretApiOptions = {},
) {
  installMockResponseGate(page);
  const projectionDeadline = options.deviceProjectionValidityMs === undefined
    ? Infinity : Date.now() + options.deviceProjectionValidityMs;
  const deviceAuthorizationExpiresAt = options.deviceAuthorizationValidityMs === undefined
    ? null : new Date(Date.now() + options.deviceAuthorizationValidityMs).toISOString();
  const accountPrincipalId =
    options.accountPrincipalId ?? CURRENT_PRINCIPAL_DID;
  const accountPrincipalCoreId = didCoreId(accountPrincipalId);
  const accountId = {
    principal_id: accountPrincipalCoreId,
    station_id: CURRENT_STATION_ID,
  };
  // `event-envelope.schema.json` closes the envelope (`additionalProperties:
  // false`) and types `actor_id` as the composite `common-ids#/$defs/actor_id`:
  // the account variant carries the complete AccountId and there is no
  // top-level `station_id` beside it. Every synthesized Event below authors
  // through this one value rather than spelling the shape again.
  const accountActorId = { kind: "account", account_id: accountId };
  let savedInviteReceivePolicy: Record<string, unknown> | undefined;
  let inviteReceivePolicyRevision = 0;
  const accountActorIdFor = (principalCoreId: string) => ({
    kind: "account" as const,
    account_id: { principal_id: principalCoreId, station_id: CURRENT_STATION_ID },
  });
  const primaryHandle =
    options.primaryHandle === undefined
      ? "alice:local.host"
      : options.primaryHandle;
  const directoryPrimaryHandle =
    options.directoryPrimaryHandle === undefined
      ? primaryHandle
      : options.directoryPrimaryHandle;
  // `handle_claim_status_view` (`schemas/handle-claim.schema.json`): the signed
  // core sits under `claim`, and the status half — who verified it, when, until
  // when — wraps it. The client reads it that way
  // (`transport::account::primary_handle_from_viewer` filters on
  // `claim.claim.subject_account_id`, `status`, `revocation` and
  // `cache_expires_at`), so a flat claim is a handle the panel silently drops.
  // Both the account viewer and the directory's handle list serve this shape,
  // so it is built once.
  const handleClaimStatusView = (handle: string, subjectPrincipalId: string) => ({
    schema: "ak.schema.handle_claim.v1",
    claim: {
      schema: "ak.schema.handle_claim_core.v1",
      handle,
      handle_aliases: [],
      subject_account_id: {
        principal_id: subjectPrincipalId,
        station_id: CURRENT_STATION_ID,
      },
      issuer_id: CURRENT_STATION_ID,
      claim: { kind: "handle_binding" },
      visibility: "public",
      audience: null,
      issued_at: "2026-04-28T12:00:00.000Z",
      expires_at: "2099-04-28T12:00:00.000Z",
      source_event_ids: [],
      proofs: [
        {
          verification_method: `${CURRENT_STATION_DID}#handle-claim-key`,
          payload_digest: `sha256:${"0".repeat(64)}`,
          created_at: "2026-04-28T12:00:00.000Z",
          domain: "ak.handle_claim_proof.v1",
          proof_purpose: "issuer_attestation",
          signature: "A".repeat(86),
        },
        {
          verification_method: `${CURRENT_STATION_DID}#handle-claim-key`,
          payload_digest: `sha256:${"0".repeat(64)}`,
          created_at: "2026-04-28T12:00:00.000Z",
          domain: "ak.handle_claim_proof.v1",
          proof_purpose: "holder_acceptance",
          signature: "A".repeat(86),
        },
      ],
    },
    status: "verified",
    evaluated_at: "2026-04-28T12:00:00.000Z",
    verifier_id: CURRENT_STATION_ID,
    verified_at: "2026-04-28T12:00:00.000Z",
    revocation: null,
    cache_expires_at: "2099-04-28T12:00:00.000Z",

  });

  // Native Contact fixtures retain exact holder/source signatures and both directions.
  const ceremony = options.contactCeremony;
  if (ceremony) {
    inksonWire("contact-ceremony-verify", ceremony);
    if (canonicalJson(ceremony.responder.account_id) !== canonicalJson(accountId)) {
      throw new Error("Contact ceremony responder differs from the active account");
    }
  }
  let ceremonyState: "incoming" | "accepted" | "updated" | "rejected" | "terminal" = "incoming";
  const acceptedCommands: Record<string, any> = {};
  const contactCommands = new Map<string, { bytes: string; outcome: Record<string, any> }>();
  const ceremonyRows = () => {
    if (!ceremony) return [];
    const f = ceremony.ceremony;
    const incoming = ceremonyState === "incoming";
    const accepted = ceremonyState === "accepted" || ceremonyState === "updated";
    const response = acceptedCommands.response ?? ceremony.response_variant?.carrier ?? f.response;
    const last = ceremonyState === "updated" ? acceptedCommands.scope_update : response;
    const scopes = accepted ? last.signed_event.payload.granted_to_peer_scopes : [];
    const byPeer = incoming || accepted ? f.request.signed_event.payload.granted_to_peer_scopes : [];
    return [{
      peer: ceremony.requester,
      state: incoming ? "pending_incoming" : accepted ? "accepted" : ceremonyState === "rejected" ? "rejected" : "tombstoned",
      request_event_id: f.request.signed_event.event_id,
      ...(accepted || ceremonyState === "terminal" ? { response_event_id: response.signed_event.event_id } : {}),
      ...(ceremonyState === "terminal" ? { tombstone_event_id: acceptedCommands.tombstone.signed_event.event_id } : {}),
      ...(accepted ? { next_prepare_input: { contact_round_digest: f.round.contact_round_digest,
        revision: ceremonyState === "updated" ? 3 : 2, predecessor_event_id: last.signed_event.event_id } } : {}),
      granted_to_peer_scopes: scopes, granted_by_peer_scopes: byPeer,
      bidirectional_scopes: scopes.filter((scope: string) => byPeer.includes(scope)),
    }];
  };
  const outgoingContactRows: Record<string, any>[] = [];
  const prestate = (query: Record<string, any>) => {
    if (query.trust_domain !== "ak:trust_domain:server.local") throw new Error("unexpected contact trust domain");
    const initial = { ...query, state: "never_written" };
    const matches = (row: any) => canonicalJson(row.peer) === canonicalJson(query.peer);
    const sent = outgoingContactRows.find(matches);
    if (sent) return { ...query, state: "written_pending", own_direction_head: { revision: 1, head_event_id: sent.request_event_id } };
    if (!ceremony || !matches({ peer: ceremony.requester })) return initial;
    const f = ceremony.ceremony;
    if (ceremonyState === "incoming") return { ...initial, inbound_pending_request: {
      request_event_id: f.request.signed_event.event_id,
      acceptance_receipt_digest: canonicalSha256(f.request.request_receipt),
    }};
    const last = (acceptedCommands.tombstone ?? acceptedCommands.scope_update ?? acceptedCommands.response ?? acceptedCommands.reject).signed_event;
    const contactDigest = f.round.contact_round_digest;
    const head = { revision: last.payload.revision, head_event_id: last.event_id };
    if (ceremonyState === "rejected" || ceremonyState === "terminal") {
      const first = ceremonyState === "terminal" ? { first_contact_round_digest: contactDigest } : {};
      return { ...query, state: "closed", own_direction_head: { ...head, ...first },
        closed_fact: { closed_at_revision: head.revision, closed_event_id: head.head_event_id, ...first } };
    }
    const ids = { first_contact_round_digest: contactDigest, current_contact_round_digest: contactDigest };
    return { ...query, state: "active", own_direction_head: { ...head, ...ids },
      active_relationship: { ...ids, granted_to_peer_scopes: last.payload.granted_to_peer_scopes,
        granted_by_peer_scopes: f.request.signed_event.payload.granted_to_peer_scopes } };
  };
  const contactOutcome = (
    resultKind: "request" | "response" | "reject" | "scope_update" | "tombstone",
    body: Record<string, any>,
    key: string,
  ) => {
    const failed = (reason_code = "contact_round_conflict") => ({
      status: "failed", reason_code,
    });
    if (!key || key !== body.signed_event?.event_id) return failed("contact_idempotency_conflict");
    const bytes = canonicalJson({ resultKind, body });
    const prior = contactCommands.get(key);
    if (prior) return prior.bytes === bytes ? prior.outcome : failed("contact_idempotency_conflict");
    const freeze = (outcome: Record<string, any>) => {
      contactCommands.set(key, { bytes, outcome });
      return outcome;
    };
    if (resultKind !== "request") {
      if (!ceremony || (ceremony.response_variant && (resultKind === "scope_update" || resultKind === "tombstone"))) return freeze(failed());
      const expected = resultKind === "response" || resultKind === "reject" ? "incoming"
        : resultKind === "scope_update" ? "accepted" : "updated";
      if (ceremonyState !== expected) return freeze(failed(ceremonyState === "terminal" ? "contact_terminal" : "contact_lineage_conflict"));
      const prior = resultKind === "tombstone" ? acceptedCommands.scope_update : acceptedCommands.response;
      const outcome = inksonWire<Record<string, any>>("contact-ceremony-operation", {
        material: ceremony, operation_kind: resultKind, body, previous: prior?.signed_event.event_id,
      });
      acceptedCommands[resultKind] = body;
      ceremonyState = resultKind === "response" ? "accepted" : resultKind === "reject" ? "rejected"
        : resultKind === "scope_update" ? "updated" : "terminal";
      return freeze(outcome);
    }
    const producer = inksonWire<{ public_key_b64url: string }>("did-key-from-seed", {
      seed_b64url: options.currentDeviceSigningSeedB64url ?? "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
    });
    const committed = inksonWire<{ outcome: Record<string, any>; contact_view: Record<string, any>; receipt: Record<string, any> }>("contact-request-commit", {
      body, holder: accountId, realm_id: PRINCIPAL_CONTROL_REALM,
      producer_verification_method: `${didFromCoreId(accountPrincipalCoreId)}#${currentDeviceId}`,
      producer_public_key_b64url: producer.public_key_b64url,
    });
    if (options.contactRequestOutcome === "failed" || outgoingContactRows.some(row =>
        canonicalJson(row.peer) === canonicalJson(committed.contact_view.peer))) return freeze(failed());
    inksonWire("contact-request-verify", { outcome: committed.outcome, receipt: committed.receipt, event: body.signed_event });
    outgoingContactRows.push(committed.contact_view);
    if (options.contactRequestOutcome === "tampered") return freeze({ ...committed.outcome, operation_kind: "reject" });
    return freeze(committed.outcome);
  };

  const directoryHandleForSubject = (subject: string) => {
    if (!directoryPrimaryHandle) {
      return null;
    }
    if (subject === accountPrincipalId) {
      return directoryPrimaryHandle;
    }
    const materialized = subject.match(/^did:web:([^:]+):users:([^:]+)$/);
    if (materialized) {
      return `${materialized[2]}:${materialized[1]}`;
    }
    const simpleExample = subject.match(/^did:web:([a-z0-9._-]+)\.example$/i);
    if (simpleExample) {
      return `${simpleExample[1].toLowerCase()}:example.com`;
    }
    return null;
  };
  const currentDeviceId =
    options.currentDeviceId ?? "ak:device:01964137-0000-7000-8000-0000000000a1";
  const currentAuthority = options.currentDeviceSigningSeedB64url || currentDeviceId !== DEMO_REALM_FIXTURE.source_authorization.event.payload.device_id
    ? inksonWire<NativeRealmFixture>("mock-realm-fixture", {
        salt: 9, title: "Arkret Demo Realm", device_id: currentDeviceId,
        ...(options.currentDeviceSigningSeedB64url ? { seed_b64url: options.currentDeviceSigningSeedB64url } : {}),
      })
    : DEMO_REALM_FIXTURE;
  const includeDemoRealms = options.includeDemoRealms ?? true;
  const includeLowFloorRealm = options.includeLowFloorRealm ?? false;
  const accountDevices = new Map<string, MockAccountDevice>();
  const deviceSigningKeys = new Map<string, string>();
  if (options.currentDeviceSigningSeedB64url) {
    const fixtureKey = inksonWire<{ did_key: string }>("did-key-from-seed", {
      seed_b64url: options.currentDeviceSigningSeedB64url,
    }).did_key;
    deviceSigningKeys.set(currentDeviceId, fixtureKey);
  }
  for (const device of options.accountDevices ?? [
    {
      device_id: "ak:device:01964137-0000-7000-8000-0000000000a1",
      status: "active",
      display_name: "Current device",
      authorized_at: "2026-04-28T12:00:00.000Z",
    },
  ]) {
    accountDevices.set(device.device_id, { ...device });
  }
  let messageCounter = 0;
  const createdRealms: Array<{
    id: string;
    title: string;
    summary: string;
    encryption_profile: string;
  }> = [];
  const projectionEvents: Array<Record<string, unknown>> = [];
  const demoNative = options.encryptedDemoRealm || options.emptyBoard || options.demoNotification
    ? nativeRealm(
        9, "Arkret Demo Realm", true, options.emptyBoard ?? false,
        options.encryptedDemoRealm ?? false, options.demoNotification ?? false,
      )
    : DEMO_REALM_FIXTURE;
  const DEMO_REALM = String(demoNative.snapshot.manifest.realm_id);
  let croppedDemo: NativeRealmFixture | undefined;
  let policyDemo: NativeRealmFixture | undefined;
  const DEMO_BOARD_SPACE = demoNative.ids.board;
  const DEMO_SECOND_BOARD_SPACE = demoNative.ids.second_board;
  const DEMO_TODO_LIST = demoNative.ids.todo;
  const DEMO_PROGRESS_LIST = demoNative.ids.progress;
  const DEMO_DONE_LIST = demoNative.ids.done;
  const DEMO_SECOND_LIST = demoNative.ids.second_list;
  const DEMO_STRAND_LEGAL_REVIEW = demoNative.ids.review;
  const DEMO_STRAND_ONBOARDING_COPY = demoNative.ids.scope;
  const DEMO_STRAND_SECURITY_SIGNOFF = demoNative.ids.security;
  const DEMO_STRAND_SECONDARY_CARD = demoNative.ids.secondary;
  let invitedRealmId = DEMO_REALM;
  const nativeFixtures = new Map<string, NativeRealmFixture>();
  const watchReads = new MockWatchReads();
  const accountContinuation = new MockAccountContinuation();
  const issuedCommittedCuts = new Map<string, {
    scope: string;
    facts: Map<string, Array<Record<string, any>>>;
  }>();
  // Per-installation mock state only; eviction never invents replay evidence.
  const committedCutBudget = 64;
  let committedCutEpoch = 0;
  const resetCommittedCuts = () => {
    committedCutEpoch += 1;
    issuedCommittedCuts.clear();
  };
  page.on("close", resetCommittedCuts);
  const historicalSignerResponses = new Map<string, Record<string, any>>();
  const registerNative = (fixture: NativeRealmFixture) => {
    nativeFixtures.set(String(fixture.snapshot.manifest.realm_id), structuredClone(fixture));
    projectionEvents.push(...fixture.committed_events.map(full => structuredClone(full.event)));
  };
  if (includeDemoRealms) {
    for (const fixture of [demoNative, CHILD_REALM_FIXTURE, GRANDCHILD_REALM_FIXTURE]) registerNative(fixture);
  }
  if (includeLowFloorRealm) registerNative(LOW_FLOOR_REALM_FIXTURE);
  if (options.invitePreview !== undefined) {
    registerNative(INVITED_NATIVE_FIXTURE);
    invitedRealmId = String(INVITED_NATIVE_FIXTURE.snapshot.manifest.realm_id);
  }
  preflightStaticMockResponses(staticMockResponseFixtures());
  const ownsSidecar = canonicalJson(accountId) === canonicalJson(CURRENT_ACCOUNT_ID);
  const sidecarId = "ak:realm:ARtoYyyaAqwT8z7xX2YLO-x_zdkPXEy8ygoDx-tu-5fm";
  function sidecarView() {
    const joinRef = (member: typeof accountId) =>
      mockCommitId(["ak.member.state", DEMO_REALM, member, "join"]).replace("ak:stream_commit:", "ak:event:");
    return {
      sidecar: {
        id: sidecarId,
        schema: "ak.schema.sidecar.v1",
        source_realm_id: DEMO_REALM,
        controller_account_id: accountId,
        state: "active",
        created_at: "2026-07-20T00:00:00.000Z",
      },
      effective_endpoints: [],
      current_permissions: [{
        agent_account_id: CURRENT_ASSISTANT_ACCOUNT_ID,
        controller_join_event_id: joinRef(accountId),
        agent_join_event_id: joinRef(CURRENT_ASSISTANT_ACCOUNT_ID),
        admission_generation: "1",
        permission_commit_id: null,
        reply_allowed: false,
        call_initiate_allowed: false,
        allowed_call_media: { audio_enabled: false, video_enabled: false, screen_share_enabled: false },
        recording_allowed: false,
        transcription_allowed: false,
      }],
      main_strand_id: mockCommitId(["ak.strand.create", sidecarId, "discussion"]).replace("ak:stream_commit:", "ak:strand:"),
      mls_context: {
        mls_group_id: mockMlsGroupId(sidecarId), epoch: "1",
        genesis_event_id: "ak:event:ASxjW4aTY3IHG1S2ppEjlCLLjAWhegQuSyKadYw7T3oh",
        current_controller_device_ready: true,
      },
      access_readiness: "key_material_pending",
    };
  }
  const seededRecoveryPolicyId =
    "ak:policy:019a6aa0-0000-7000-8000-0000000000bb";
  const seededBackupHpkeKey =
    "z6LSbsw3xDCtsMcRWf8HqYViCDXmadAiioEcZCiefbnKxNjt";
  const recoveryPolicy: Record<string, unknown> | null =
    options.preseedRecoveryMaterial === true
      ? {
          policy_id: seededRecoveryPolicyId,
          account_id: accountId,
          policy_revision: 1,
          acceptance_basis_commit_id: mockCommitId(seededRecoveryPolicyId),
          trust_domain: "ak:trust_domain:coland.local",
          methods: [{ kind: "did_root" }],
          issued_at: "2026-07-29T00:00:00.000Z",
          accepted_at: "2026-07-29T00:00:01.000Z",
        }
      : null;
  const keyBackups = new Map<string, Record<string, unknown>>();
  if (options.preseedRecoveryMaterial === true) {
    const backupId = "ak:backup:019a6aa0-0000-7000-8000-000000000002";
    keyBackups.set(backupId, {
      backup_id: backupId,
      actor_id: accountActorId,
      device_id: currentDeviceId,
      backup_kind: "secret_storage",
      backup_version: "v1",
      created_at: "2026-07-29T00:00:02.000Z",
      ciphertext_digest: `sha256:${"b".repeat(64)}`,
      encryption: {
        recipient_kind: "recovery_public_key",
        recipient_key_ref: "recovery-key-e2e",
      },
      series_id: "ak:backup_series:019a6aa0-0000-7000-8000-000000000003",
      series_sequence: 0,
      contents: [{ item_kind: "private_account_state", secret_key: "e2e-preseeded-state" }],
    });
  }
  const lifecycleCommits = new Map<string, { request: string; commit: Record<string, any>; event: Record<string, any> }>();
  let agentHead = demoNative.managed_agent.runtime_authorization.commit;
  let agentStatusCommitId = String(demoNative.managed_agent.genesis.commit.commit_id);
  const personalAgents = new Map<string, Record<string, unknown>>();
  const personalAgentKeyStates = new Map<string, Record<string, unknown>>();
  const personalAgentGrants = new Map<string, Array<Record<string, unknown>>>();
  const provisionRequests = new Map<string, { canonical: string; receipt: Record<string, unknown> }>();
  // Two orthogonal axes (key-management.md §3.6.1). Store lifecycle intent on
  // the Agent projection and derive runtime readiness only from active authorization
  // facts, matching the public SDK model.
  const projectAgentAxes = (
    agentId: string,
  ): { lifecycle: string; runtime_state: string } => {
    const stored = String(personalAgents.get(agentId)?.lifecycle ?? "active");
    const lifecycle = stored === "deactivated" ? "deactivated" : stored === "paused" ? "paused" : "active";
    const ks = personalAgentKeyStates.get(agentId);
    const keyed = Boolean(
      ks &&
      Array.isArray(ks.active_authorizations) && ks.active_authorizations.length > 0,
    );
    return { lifecycle, runtime_state: keyed ? "ready" : "pending_runtime_key" };
  };
  const projectAgent = (agentId: string): Record<string, unknown> => {
    const axes = projectAgentAxes(agentId);
    const readiness =
      axes.runtime_state === "ready"
        ? { state: "ready", blockers: [] }
        : {
            state: "not_ready",
            blockers: ["runtime_key_missing"],
          };
    return {
      ...personalAgents.get(agentId),
      lifecycle: axes.lifecycle,
      readiness,
      presence: {
        state: "unknown",
        expires_at: "2099-01-01T00:00:30.000Z",
        refresh_at: "2099-01-01T00:00:00.000Z",
      },
    };
  };
  // A consumed bootstrap handle is absent from the public key-state DTO.
  const activeAssistantId = demoNative.managed_agent.account_id.principal_id;
  const activeAssistantKeyState = {
    agent_id: activeAssistantId,
    controller_account_id: accountId,
    principal_control_realm_id: demoNative.managed_agent.principal_control_realm_id,
    requested_scope: demoNative.managed_agent.requested_scope,
    control_commit_id: demoNative.managed_agent.runtime_authorization.commit.commit_id,
    current_key_authorization: demoNative.managed_agent.runtime_authorization,
    current_signer_evidence: {
      authenticated_signer_evidence: {
        signer_kind: "agent",
        subject_id: activeAssistantId,
        verification_method: demoNative.managed_agent.runtime_authorization.event.payload.verification_method,
        public_key_jwk: {
          kty: "OKP", crv: "Ed25519", x: demoNative.managed_agent.runtime_authorization.event.payload.public_key.key,
        },
        authority_commit_id: demoNative.managed_agent.runtime_authorization.commit.commit_id,
        resolved_at: demoNative.managed_agent.runtime_authorization.commit.committed_at,
      },
    },
    active_authorizations: [
      {
        key_id: demoNative.managed_agent.runtime_authorization.event.payload.key_id,
        verification_method: demoNative.managed_agent.runtime_authorization.event.payload.verification_method,
        authorized_event_id: demoNative.managed_agent.runtime_authorization.event.event_id,
      },
    ],
  };
  if (options.seedDefaultActiveAgent !== false) {
    personalAgents.set(activeAssistantId, {
      agent_id: activeAssistantId,
      display_name: "Alice Assistant",
      slug: "assistant",
      avatar_blob_ref: DEMO_BLOB_REF,
      lifecycle: "active",
      created_at: demoNative.managed_agent.genesis.event.created_at,
      updated_at: demoNative.managed_agent.runtime_authorization.event.created_at,
    });
    personalAgentKeyStates.set(activeAssistantId, activeAssistantKeyState);
  }
  personalAgents.set("ak:did_core:web:agents.example:deactivated", {
    agent_id: "ak:did_core:web:agents.example:deactivated",
    display_name: "Deactivated Agent",
    slug: "deactivated",
    lifecycle: "deactivated",
    created_at: "2026-07-05T00:00:00.000Z",
    updated_at: "2026-07-06T00:10:00.000Z",
  });
  if (options.includeUnkeyedAgent) {
    const unkeyedAgentId = "ak:did_core:web:agents.example:summary";
    const unkeyedRealmId =
      "ak:realm:AQ4lJ43jR05ytJIf7AGNbPU_MuY1FqT_ny_e8MhCCnwc";
    const unkeyedScope = {
      actions: [
        "ak.event.read",
        "ak.message.create",
        "ak.reaction.add",
        "ak.self.committed_event.stream.subscribe.v1",
        "ak.self.committed_event.read.scan.v1",
        "ak.self.events.command.submit.v1",
      ],
      resources: [
        {
          kind: "operation",
          operation: "ak.self.committed_event.stream.subscribe.v1",
        },
      ],
    };
    personalAgents.set(unkeyedAgentId, {
      agent_id: unkeyedAgentId,
      slug: "summary",
      lifecycle: "active",
      created_at: "2026-07-06T00:00:00.000Z",
      updated_at: "2026-07-06T00:10:00.000Z",
    });
    personalAgentKeyStates.set(unkeyedAgentId, {
      agent_id: unkeyedAgentId,
      controller_account_id: accountId,
      principal_control_realm_id: unkeyedRealmId,
      requested_scope: unkeyedScope,
      control_commit_id: mockCommitId([unkeyedRealmId, "agent-control-genesis"]),
    });
    personalAgentGrants.set(unkeyedAgentId, []);
  }
  const eventRealmId = (event: Record<string, unknown>) => {
    const explicitRealm = (event.scope_ref as Record<string, unknown> | undefined)?.realm_id;
    if (explicitRealm !== undefined) {
      return String(explicitRealm);
    }
    // Root-scoped RealmCreate obtains its Realm from the exact native Commit.
    for (const fixture of nativeFixtures.values()) {
      const full = fixture.committed_events.find(
        (full) => full.event.event_id === event.event_id,
      );
      if (full) {
        return String(full.commit.stream_ref.realm_id);
      }
    }
    throw new Error(`no exact SDK fixture Realm for ${String(event.event_id)}`);
  };
  const committedEventView = (
    event: Record<string, unknown>,
    streamPosition: number,
  ) => {
    const fixture = nativeFixtures.get(eventRealmId(event));
    const full = fixture?.committed_events.find(full => full.event.event_id === event.event_id);
    if (!full || canonicalJson(full.event) !== canonicalJson(event)) {
      throw new Error(`no exact SDK fixture Commit for ${String(event.event_id)} at ${streamPosition}`);
    }
    return full;
  };
  const inviteDeliveryContent = options.invitePreview === undefined
    ? null
    : {
        schema: "ak.schema.invite_delivery.v1",
        updated_at: "2026-09-27T00:00:00.000Z",
        delivery_entries: [
          {
            invite_id: DEMO_INVITE_ID,
            realm_id: invitedRealmId,
            inviter_account_id: INVITED_NATIVE_FIXTURE.identity.account_id,
            authority_locator_hints: [
              {
                service_kind: "station",
                service_id: CURRENT_STATION_ID,
                source: "invite",
              },
            ],
            received_at: "2026-09-27T00:00:00.000Z",
            expires_at: "2099-09-27T00:00:00.000Z",
          },
        ],
      };
  const inviteAuthorityBundle = () => {
    const fixture = nativeFixtures.get(invitedRealmId);
    if (!fixture) throw new Error("invite preview has no accepted native authority source");
    return inksonWire<Record<string, any>>("mock-realm-authority-bundle", fixture);
  };
  const nativeReadable = (fixture: NativeRealmFixture) =>
    !fixture.invite_recipient || fixture.snapshot.page.entries.some(
      (row: Record<string, any>) => row.selector?.kind === "member_state"
        && canonicalJson(row.selector.actor_id) === canonicalJson(CURRENT_ACCOUNT_ACTOR_ID)
        && row.value?.membership === "join",
    );
  let invitePreviewAttempts = 0;
  const accountDeviceSummaries = () =>
    Array.from(accountDevices.values()).map((device) => {
      const summary: Record<string, unknown> = {
        device_id: device.device_id,
        status: device.status ?? "active",
         verification_state: device.verification_state ?? "unresolved",
      };
      if (summary.verification_state === "verified" || summary.verification_state === "stale") {
        summary.verification_source = "genesis";
        summary.authorized_event_id = device.device_id === currentDeviceId
          ? currentAuthority.source_authorization.event.event_id
          : DEMO_FRONTIER_EVENT;
      }
      if (device.display_name !== undefined) {
        summary.display_name = device.display_name;
      }
      if (device.authorized_at) {
        summary.authorized_at = device.authorized_at;
      }
      if (device.revoked_at) {
        summary.revoked_at = device.revoked_at;
      }
      return summary;
    });
  const markDeviceAuthorized = (deviceId: string) => {
    accountDevices.set(deviceId, {
      ...(accountDevices.get(deviceId) ?? {
        device_id: deviceId,
        display_name: "Current device",
      }),
      status: "active",
      verification_state: "verified",
      authorized_at: new Date().toISOString(),
      revoked_at: null,
    });
  };
  const producerSigningKeys = (events: Array<Record<string, any>>) =>
    Object.fromEntries(
      events.map((event) => {
        const method = event.proofs?.[0]?.verification_method;
        if (typeof method !== "string") {
          throw new Error(
            "accepted Event mock requires a producer verification method",
          );
        }
        const [controller, fragment] = method.split("#", 2);
        const key = controller.startsWith("did:key:")
          ? controller
          : deviceSigningKeys.get(fragment);
        if (typeof key !== "string" || !key.startsWith("did:key:")) {
          throw new Error(
            `accepted Event mock has no signing key for ${method}`,
          );
        }
        return [method, key];
      }),
    );
  const boardSpaceContainers: SpaceContainerProjection[] = options.emptyBoard
    ? []
    : [
        {
          space_id: DEMO_BOARD_SPACE,
          realm_id: DEMO_REALM,
          kind: "board",
          title: "Persisted demo board",
          state: "active",
        },
        {
          space_id: DEMO_SECOND_BOARD_SPACE,
          realm_id: DEMO_REALM,
          kind: "board",
          title: "Secondary planning board",
          state: "active",
        },
        {
          space_id: DEMO_TODO_LIST,
          realm_id: DEMO_REALM,
          kind: "list",
          title: "To Do",
          state: "active",
          rank: "U",
          parent_space_id: DEMO_BOARD_SPACE,
        },
        {
          space_id: DEMO_PROGRESS_LIST,
          realm_id: DEMO_REALM,
          kind: "list",
          title: "In Progress",
          state: "active",
          rank: "f",
          parent_space_id: DEMO_BOARD_SPACE,
        },
        {
          space_id: DEMO_DONE_LIST,
          realm_id: DEMO_REALM,
          kind: "list",
          title: "Done",
          state: "active",
          rank: "p",
          parent_space_id: DEMO_BOARD_SPACE,
        },
        {
          space_id: DEMO_SECOND_LIST,
          realm_id: DEMO_REALM,
          kind: "list",
          title: "Selected Backlog",
          state: "active",
          rank: "U",
          parent_space_id: DEMO_SECOND_BOARD_SPACE,
        },
      ];
  const boardStrandProjections: StrandProjection[] = options.emptyBoard
    ? []
    : [
        {
          strand_id: DEMO_STRAND_LEGAL_REVIEW,
          realm_id: DEMO_REALM,
          title: "Legal review for public beta",
          summary:
            "Finalize external processor wording before launch checklist can move.",
          state: "active",
          board_space_id: DEMO_BOARD_SPACE,
          list_space_id: DEMO_TODO_LIST,
          rank: "U",
          assigned_to_relations: [
            {
              relation_id: "ak:relation:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",
              actor_id: accountActorIdFor(accountPrincipalCoreId),
            },
          ],
          fields: {
            labels: ["legal", "beta"],
            due_at: "May 08",
            discussion_visibility: "locked",
            discussion_ref_hash: "sha256:locked-private-decision",
            locked_reason:
              "You can see that a restricted discussion is linked, but not its name or members.",
          },
        },
        {
          strand_id: DEMO_STRAND_ONBOARDING_COPY,
          realm_id: DEMO_REALM,
          title: "Onboarding copy",
          summary:
            "Waiting on discussion-scoped feedback from support and docs reviewers.",
          state: "active",
          board_space_id: DEMO_BOARD_SPACE,
          list_space_id: DEMO_PROGRESS_LIST,
          rank: "U",
          assigned_to_relations: [
            {
              relation_id: "ak:relation:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC",
              actor_id: accountActorIdFor("ak:did_core:web:bob.example"),
            },
          ],
          fields: { labels: ["copy", "support"], due_at: "May 10" },
        },
        {
          strand_id: DEMO_STRAND_SECURITY_SIGNOFF,
          realm_id: DEMO_REALM,
          title: "Security sign-off",
          summary:
            "Projection detected a stale column head after an offline move.",
          state: "active",
          board_space_id: DEMO_BOARD_SPACE,
          list_space_id: DEMO_DONE_LIST,
          rank: "U",
          assigned_to_relations: [
            {
              relation_id: "ak:relation:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD",
              actor_id: accountActorIdFor("ak:did_core:web:carol.example"),
            },
          ],
          fields: { labels: ["security", "reviewed"], due_at: "May 01" },
        },
        {
          strand_id: DEMO_STRAND_SECONDARY_CARD,
          realm_id: DEMO_REALM,
          title: "Secondary board card",
          summary:
            "Only visible after the Board selector switches projection scope.",
          state: "active",
          board_space_id: DEMO_SECOND_BOARD_SPACE,
          list_space_id: DEMO_SECOND_LIST,
          rank: "U",
          assigned_to_relations: [
            {
              relation_id: "ak:relation:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE",
              actor_id: accountActorIdFor("ak:did_core:web:dana.example"),
            },
          ],
          fields: { labels: ["planning"], due_at: "May 12" },
        },
      ];
  let appletMetadataResolution: any;
  const acceptedAccountDataEvents = structuredClone(options.initialAccountDataEvents ?? []);
  const remaining = remainingOperationMock({
    accountId, actor: accountActorId, did: accountPrincipalId, deviceId: currentDeviceId,
    seed: options.currentDeviceSigningSeedB64url ?? Buffer.alloc(32, 1).toString("base64url"),
    realmId: DEMO_REALM, principalRealmId: demoNative.identity.principal_control_realm_id, demo: demoNative,
    nativeFixtures, agents: personalAgents, agentProjection: projectAgent, agentAxes: projectAgentAxes,
    stationAccountData: () => inviteDeliveryContent,
    initialAccountDataEvents: acceptedAccountDataEvents,
    onAccountDataAccepted: event => { if (!acceptedAccountDataEvents.some(prior => prior.event_id === event.event_id)) acceptedAccountDataEvents.push(structuredClone(event)); },
    accountDataRules: JSON.parse(readFileSync(resolve(inksonRepoRoot, "../arkret/spec/v1/artifacts/registry/account-data-key-registry.json"), "utf8")).account_data_key_patterns,
    native: (command, value) => inksonWire(command as Parameters<typeof inksonWire>[0], value),
    validate: validateMockSchema, json,
    problem: (route, code, detail, extensions, headers) => {
      const problem = { ...buildMockProblem(code, detail), ...extensions };
      return route.fulfill({ status: problem.status, contentType: "application/problem+json", json: problem, headers });
    },
    operation: (method, path) => mockOperationForRequest(method, path).operation_id,
    appletResolution: () => appletMetadataResolution ??= inksonWire("service-resolution", { service_kind: "applet_service" }),
    appletDescribe: resolution => ({ ...principalServiceDescribe("https://applet.example/"),
      service_id: resolution.service_id, service_kind: "applet_service", supported_profiles: [], authentication_metadata: {},
      service_resolution: { did: resolution.normalized_did_document.did,
        method_history_head: resolution.method_history_evidence.boundary.to_method_history_head,
        version_id: resolution.method_history_evidence.boundary.to_version_id },
      ...currentHttpDescribeCapabilities([], "https://applet.example/"),
    }),
  });
  const archivalReads = options.nativeReadEvidence ? nativeReadReplay(
    mockOperationForRequest, validateMockSchema, json,
    (route, code, detail) => mockProblem(route, code, detail),
  ) : undefined;
  await page.route("**/*", async (rawRoute) => {
    const route = guardMockRoute(rawRoute);
    const url = new URL(route.request().url());
    if (archivalReads && url.pathname.startsWith("/_arkret/") && await archivalReads(route, url)) return;
    if (url.hostname === "applet.example" && url.pathname.startsWith("/_arkret/") && await remaining(route, url)) return;
    if (url.hostname === "directory.example") {
      const headers = route.request().headers();
      for (const name of ["authorization", "dpop", "cookie", "signature", "signature-input", "source-service-id", "destination-service-id"]) {
        expect(headers[name], `public Directory request leaked ${name}`).toBeUndefined();
      }
      if (url.pathname.startsWith("/_arkret/") && ![
        "/_arkret/find/directory/describe",
        "/_arkret/find/directory/realms/search",
        "/_arkret/find/directory/realms/resolve",
      ].includes(url.pathname)) {
        return mockProblem(route, "not_found", "resource not found");
      }
    }
    if (url.pathname === "/health") {
      return json(route, { ok: true, service: "server", storage: "memory" });
    }
    if (
      url.hostname === "auth.local.host" &&
      url.pathname === "/.well-known/openid-configuration"
    ) {
      return json(route, {
        issuer: "https://auth.local.host/",
        authorization_endpoint: "https://auth.local.host/authorize",
        token_endpoint: "https://auth.local.host/oauth/token",
        userinfo_endpoint: "https://auth.local.host/oauth/userinfo",
        code_challenge_methods_supported: ["plain", "S256"],
        scopes_supported: ["openid", "profile"],
      });
    }
    if (url.hostname === "auth.local.host" && url.pathname === "/authorize") {
      return route.fulfill({
        status: 200,
        contentType: "text/html",
        body: '<!doctype html><main data-testid="coauth-login"><h1>Sign in</h1><p>coauth</p><a href="/register">Create account</a><a href="/recovery">Lost password or account</a></main>',
      });
    }
    if (url.hostname === "server.local" && url.pathname === "/webvh/service/did.json") {
      const entries = currentPrincipalServiceResolution.method_history_evidence.log_entries;
      return route.fulfill({ status: 200, contentType: "application/did+json", body: JSON.stringify(entries[entries.length - 1].state) });
    }
    if (url.hostname === "server.local" && url.pathname === "/webvh/service/did.jsonl") {
      return route.fulfill({ status: 200, contentType: "application/jsonl", body: currentPrincipalServiceResolution.method_history_evidence.log_entries.map((entry: unknown) => JSON.stringify(entry)).join("\n") + "\n" });
    }
    if (url.hostname === "server.local" && url.pathname === "/webvh/service/did-witness.json") {
      return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(currentPrincipalServiceResolution.method_history_evidence.witness_records) });
    }
    if (url.hostname === "directory.example" && url.pathname === "/.well-known/did.json") {
      return route.fulfill({ status: 200, contentType: "application/did+json", body: canonicalJson(currentDirectoryDocument) });
    }
    if (url.hostname === "alice.example" && url.pathname === "/webvh/alice/did.json") {
      return route.fulfill({ status: 200, contentType: "application/did+json", body: canonicalJson(DEMO_REALM_FIXTURE.identity.document) });
    }
    if (url.hostname === "alice.example" && url.pathname === "/webvh/alice/did.jsonl") {
      return route.fulfill({ status: 200, contentType: "application/jsonl", body: canonicalJson(DEMO_REALM_FIXTURE.identity.inception_log_entry) + "\n" });
    }
    if (url.hostname === "bob.example" && url.pathname === "/webvh/bob/did.json") {
      return route.fulfill({ status: 200, contentType: "application/did+json", body: canonicalJson(INVITED_NATIVE_FIXTURE.identity.document) });
    }
    if (url.hostname === "bob.example" && url.pathname === "/webvh/bob/did.jsonl") {
      return route.fulfill({ status: 200, contentType: "application/jsonl", body: canonicalJson(INVITED_NATIVE_FIXTURE.identity.inception_log_entry) + "\n" });
    }
    if (!url.pathname.startsWith("/_arkret/")) {
      return route.continue();
    }
    if (
      url.pathname === "/_arkret/describe" &&
      route.request().method() === "GET"
    ) {
      if (url.hostname === "auth.local.host") {
        return mockProblem(route, "not_found", "authentication providers do not expose a public Arkret service role");
      }
      return json(route, principalServiceDescribe(`${url.origin}/`));
    }

    if (
      url.pathname.startsWith("/_arkret/self/realms/") &&
      url.pathname.endsWith("/spaces") &&
      route.request().method() === "GET"
    ) {
      const realmId = decodeURIComponent(url.pathname.split("/")[4] ?? DEMO_REALM);
      const current = nativeFixtures.get(realmId)?.snapshot.page.entries ?? [];
      const spaces = boardSpaceContainers.filter(space => space.realm_id === realmId).map(space => {
        const row = current.find(entry => entry.selector.kind === "space" && entry.selector.space_id === space.space_id);
        return row ? { ...space, rank: row.value.rank } : space;
      });
      return json(route, {
        total_count: spaces.length,
        spaces,
        has_more: false,
      });
    }

    if (
      url.pathname.startsWith("/_arkret/self/realms/") &&
      url.pathname.endsWith("/strands") &&
      route.request().method() === "GET"
    ) {
      const realmId = decodeURIComponent(url.pathname.split("/")[4] ?? DEMO_REALM);
      const strands = boardStrandProjections.filter(strand => strand.realm_id === realmId);
      // A Strand list is not a Board-only list. Include accepted standalone
      // Chat current rows without inventing tracks in the wire projection.
      for (const row of nativeFixtures.get(realmId)?.snapshot.page.entries ?? []) {
        if (row.selector.kind !== "strand" || row.value?.state !== "active"
          || strands.some(strand => strand.strand_id === row.selector.strand_id)) continue;
        strands.push({ strand_id: row.selector.strand_id, realm_id: realmId,
          state: row.value.state, title: row.value.metadata?.title,
          summary: row.value.metadata?.summary });
      }
      return json(route, {
        total_count: strands.length,
        strands: strands.map(
          ({ fields: _fields, ...strand }) => strand,
        ),
        has_more: false,
      });
    }

    if (
      url.pathname === "/_arkret/self/events" &&
      route.request().method() === "POST"
    ) {
      const body = await route.request().postDataJSON();
      const originals = Array.isArray(body.events) ? body.events : [body];
      if (originals.some((item: any) =>
        item?.event?.kind === "ak.agent.provision" ||
        (item?.event?.kind === "ak.realm.create" &&
          (item.event.payload?.object?.purpose === "agent_control" || item.event.payload?.birth_anchor_assertion))
      )) {
        return mockProblem(route, "schema_violation", "Agent birth requires the dedicated provision operation");
      }
      const lifecycle = body.event;
      if (lifecycle?.kind === "ak.policy.set" && lifecycle?.payload?.value?.schema === "ak.schema.recovery_policy.v1") {
        validateMockSchema("schemas/authority-commit-operations.schema.json#/$defs/self_submit_request_body", body);
        return mockProblem(route, "unsupported", "This fixture does not admit recovery policy Events.", "not_implemented");
      }
      if (["ak.agent.pause", "ak.agent.resume", "ak.agent.deactivate"].includes(lifecycle?.kind)) {
        validateMockSchema("schemas/authority-commit-operations.schema.json#/$defs/self_submit_request_body", body);
        const id = lifecycle.actor_id?.account_id?.principal_id;
        const agent = personalAgents.get(id);
        const keys = personalAgentKeyStates.get(id);
        if (!agent || !keys || lifecycle.scope_ref.realm_id !== keys.principal_control_realm_id ||
          canonicalJson(lifecycle.executed_by) !== canonicalJson(accountActorId) ||
          lifecycle.authorization_ref !== keys.principal_control_realm_id.replace(/^ak:realm:/, "ak:event:")) {
          return mockProblem(route, "capability_denied", "Agent controller or PCR mismatch");
        }
        if (Object.keys(body).length !== 1) return mockProblem(route, "schema_violation", "Agent lifecycle requires one signed Event");
        if (id !== demoNative.managed_agent.account_id.principal_id) return mockProblem(route, "failed_precondition", "Agent has no accepted fixture PCR head");
        const previous = lifecycleCommits.get(lifecycle.event_id);
        if (previous) {
          if (previous.request !== canonicalJson(body)) return mockProblem(route, "duplicate_conflict", "changed lifecycle submission");
          return json(route, { status: "duplicate", commit: previous.commit });
        }
        const action = lifecycle.kind.split(".").at(-1);
        if ((action === "deactivate" && lifecycle.payload.expected_status !== agent.lifecycle) ||
          agent.lifecycle === "deactivated" ||
          (action === "resume" && agent.lifecycle !== "paused") || (action === "pause" && agent.lifecycle !== "active")) {
          const reason = agent.lifecycle === "deactivated" ? "agent_deactivated" : agent.lifecycle === "paused" ? "agent_paused" : "reducer_projection_failed";
          return mockProblem(route, "failed_precondition", "Agent lifecycle precondition failed", reason);
        }
        if (lifecycle.payload.expected_commit_id !== agentStatusCommitId) {
          return mockProblem(route, "cas_conflict", "Agent status revision changed");
        }
        const outcome = inksonWire<{status: string; commit: Record<string, any>}>("mock-realm-submit", {
          fixture: null, request: body, agent_previous: agentHead,
          idempotency_key: route.request().headers()["idempotency-key"],
          seed_b64url: options.currentDeviceSigningSeedB64url ?? "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
          device_id: currentDeviceId,
        });
        agentHead = outcome.commit;
        agentStatusCommitId = String(outcome.commit.commit_id);
        keys.control_commit_id = agentStatusCommitId;
        lifecycleCommits.set(lifecycle.event_id, { request: canonicalJson(body), commit: outcome.commit, event: lifecycle });
        agent.lifecycle = action === "deactivate" ? "deactivated" : action === "pause" ? "paused" : "active";
        agent.updated_at = outcome.commit.committed_at;
        if (action === "deactivate") {
          keys.active_authorizations = [];
          personalAgentGrants.set(id, []);
        }
        return json(route, outcome);
      }
      let syncToken = "sx:e2e:event";
      const submittedEntries = Array.isArray(body.events)
        ? body.events
        : [body];
      const submittedEvents = submittedEntries.map(
        (entry: Record<string, any>) => entry.event ?? entry,
      );
      const explicitRealm = submittedEvents.map((event: Record<string, any>) => event.scope_ref.realm_id)
        .find((realm: unknown) => typeof realm === "string");
      const existingCommit = Array.from(nativeFixtures.values()).flatMap(fixture => fixture.committed_events)
        .find(full => full.event.event_id === submittedEvents[0]?.event_id);
      const requestedRealm = explicitRealm ?? existingCommit?.commit.stream_ref.realm_id;
      const accepted = inksonWire<{
        fixture: NativeRealmFixture; outcome: Record<string, any>; problem?: Record<string, any>;
      }>("mock-realm-submit", {
        fixture: requestedRealm ? nativeFixtures.get(String(requestedRealm)) ?? null : null,
        request: body,
        idempotency_key: route.request().headers()["idempotency-key"],
        seed_b64url: options.currentDeviceSigningSeedB64url ?? "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
        device_id: currentDeviceId,
      });
      if (accepted.problem) {
        return json(route, accepted.problem, Number(accepted.problem.status), "application/problem+json");
      }
      const realmId = String(accepted.fixture.snapshot.manifest.realm_id);
      if ((requestedRealm !== undefined && String(requestedRealm) !== realmId)
        || accepted.fixture.committed_events.some(full => full.commit.stream_ref.realm_id !== realmId)) {
        throw new Error("native accepted fixture has inconsistent Realm/stream bindings");
      }
      nativeFixtures.set(realmId, accepted.fixture);
      for (const full of accepted.fixture.committed_events) {
        if (!projectionEvents.some(event => event.event_id === full.event.event_id)) projectionEvents.push(full.event);
      }
      for (const event of submittedEvents) {
        if (event.kind === "ak.invite.accept") {
          expect(event.payload.invite_id).toBe(DEMO_INVITE_ID);
          expect(event.actor_id).toEqual(CURRENT_ACCOUNT_ACTOR_ID);
          expect(nativeReadable(accepted.fixture)).toBe(true);
          const profile = accepted.fixture.snapshot.page.entries.find(
            (row: Record<string, any>) => row.selector.kind === "realm_profile",
          )?.value;
          if (!createdRealms.some(realm => realm.id === realmId)) {
            createdRealms.push({ id: realmId, title: profile?.title ?? "Invited Realm",
              summary: profile?.summary ?? "", encryption_profile: "none" });
          }
          continue;
        }
        if (event.kind === "ak.device.authorize") {
          // Project only the original accepted by the native SDK. Pairing and
          // generation anchors deliberately have different proof carriers.
          const original = accepted.fixture.committed_events.find(
            full => full.event.event_id === event.event_id,
          )?.event;
          if (original?.kind !== "ak.device.authorize") {
            throw new Error("missing accepted device authorization");
          }
          const { device_id, device_public_key_did } = original.payload;
          markDeviceAuthorized(device_id);
          deviceSigningKeys.set(device_id, device_public_key_did);
          continue;
        }
        if (event.kind !== "ak.realm.create") continue;
        const id = realmId;
        const title =
          event.payload?.object?.title ??
          event.payload?.title ??
          event.payload?.fields?.title ??
          "Setup Strand Space";
        const summary =
          event.payload?.object?.summary ??
          event.payload?.summary ??
          event.payload?.fields?.summary ??
          "Created from inkson realm setup";
        const encryptionProfile =
          event.payload?.object?.encryption_profile ??
          event.payload?.encryption_profile ??
          "mls_rfc9420";
        if (!createdRealms.some((realm) => realm.id === id)) {
          createdRealms.push({
            id,
            title,
            summary,
            encryption_profile: encryptionProfile,
          });
        }
        if (event.kind === "ak.realm.create") {
          for (const accepted of submittedEvents) {
            if (
              typeof accepted.event_id === "string" &&
              !projectionEvents.some((projected) => projected.event_id === accepted.event_id)
            ) {
              projectionEvents.push(accepted);
            }
          }
        }
        if (
          typeof event.event_id === "string" &&
          !projectionEvents.some(
            (projected) => projected.event_id === event.event_id,
          )
        ) {
          projectionEvents.push(event);
        }
      }
      const hasAcceptedCurrentRevision = (current: Record<string, any>) =>
        accepted.fixture.committed_events.some(full =>
          full.commit.commit_id === current.revision.commit_id
          && full.commit.stream_position === current.revision.stream_position
          && full.commit.stream_ref.kind === "realm"
          && full.commit.stream_ref.realm_id === realmId);
      for (const event of submittedEvents) {
        if (event.kind !== "ak.space.create") continue;
        const spaceId = `ak:space:${event.event_id.slice("ak:event:".length)}`;
        const current = accepted.fixture.snapshot.page.entries.find(
          (row: Record<string, any>) => row.selector.kind === "space"
            && row.selector.space_id === spaceId,
        );
        const object = current?.value;
        if (!object || Object.hasOwn(object, "id") || Object.hasOwn(object, "realm_id")
          || !hasAcceptedCurrentRevision(current)) {
          throw new Error("Space display projection requires its accepted current object");
        }
        const parent = accepted.fixture.snapshot.page.entries.find(
          (row: Record<string, any>) => row.selector.kind === "space_parent"
            && row.selector.space_id === spaceId,
        );
        if (!parent || !hasAcceptedCurrentRevision(parent)) {
          throw new Error("Space display projection requires its current parent selector");
        }
        if (!boardSpaceContainers.some((row) => row.space_id === spaceId)) {
          boardSpaceContainers.push({
            space_id: spaceId,
            realm_id: realmId,
            kind: object.kind,
            title: object.title ?? spaceId,
            state: object.state,
            rank: object.rank,
            parent_space_id: parent.value.parent_space_id ?? undefined,
          });
        }
      }
      if (submittedEvents.some((event: Record<string, any>) => event.kind === "ak.message.create")) {
        messageCounter += 1;
        syncToken = `sx:e2e:message-${messageCounter}`;
      }
      for (const event of submittedEvents) {
        const isPlacement = event.kind === "ak.strand.move" || event.kind === "ak.strand.reorder";
        if (event.kind !== "ak.strand.create" && !isPlacement) {
          continue;
        }
        const full = accepted.fixture.committed_events.find(
          (row) => row.event.event_id === event.event_id,
        );
        if (!full || full.commit.event_id !== event.event_id) {
          throw new Error("Strand display projection requires its accepted Event");
        }
        const strandId = event.kind === "ak.strand.create"
          ? `ak:strand:${event.event_id.slice("ak:event:".length)}`
          : event.payload.strand_id;
        const current = accepted.fixture.snapshot.page.entries.find(
          (row: Record<string, any>) => row.selector.kind === "strand"
            && row.selector.strand_id === strandId,
        );
        // The selector supplies the Strand ID, and the accepted stream supplies its Realm.
        if (!current?.value || Object.hasOwn(current.value, "id") || Object.hasOwn(current.value, "realm_id")
          || !hasAcceptedCurrentRevision(current)) {
          throw new Error("Strand display projection requires its exact current object");
        }
        const currentFull = accepted.fixture.committed_events.find(
          (row) => row.commit.commit_id === current.revision.commit_id
            && row.commit.stream_position === current.revision.stream_position,
        );
        if (!currentFull || currentFull.commit.stream_ref.realm_id !== realmId) {
          throw new Error("Strand display projection requires its accepted current revision");
        }
        const positions = isPlacement
          ? accepted.fixture.snapshot.page.entries.filter(
            (row: Record<string, any>) => row.selector.kind === "strand_position"
              && row.selector.board_space_id === event.payload.board_space_id
              && row.selector.strand_id === strandId
              && row.value !== null,
          )
          : [];
        if (isPlacement && (positions.length !== 1
          || !hasAcceptedCurrentRevision(positions[0])
          || positions[0].revision.commit_id !== full.commit.commit_id
          || positions[0].revision.stream_position !== full.commit.stream_position)) {
          throw new Error("Strand display placement requires its exact accepted Board/Strand pair");
        }
        const position = positions[0];
        const object = current.value;
        const existing = boardStrandProjections.findIndex(
          (row) => row.strand_id === strandId,
        );
        const nextProjection: StrandProjection = {
          ...(existing >= 0 ? boardStrandProjections[existing] : {}),
          strand_id: strandId,
          realm_id: realmId,
          title: object.metadata?.title,
          summary: object.metadata?.summary,
          state: object.state ?? "active",
          board_space_id: position?.selector.board_space_id,
          list_space_id: position?.value.list_space_id,
          rank: position?.value.rank,
          fields: object.metadata?.fields ?? {},
        };
        if (existing >= 0) {
          boardStrandProjections[existing] = nextProjection;
        } else {
          boardStrandProjections.push(nextProjection);
        }
        messageCounter += 1;
        syncToken = `sx:e2e:strand-${messageCounter}`;
      }
      return json(route, accepted.outcome);
    }

    if (
      url.pathname === "/_arkret/open/mimi/provider-directory" &&
      route.request().method() === "GET"
    ) {
      return json(route, mimiProviderDirectory());
    }

    if ((url.pathname.startsWith("/_arkret/open/mimi/") || url.pathname.startsWith("/_arkret/peer/mimi/")) && route.request().method() === "POST") {
      // This browser fixture has account credentials, never a provider Service
      // signer. Provider authority and MLS/claim results need the native SUT.
      throw new Error("provider-only MIMI POST requires a native authenticated provider fixture");
    }

    if (url.pathname === "/_arkret/gate/account/register" && route.request().method() === "POST") {
      // Registration requires an Account Authority binding receipt and accepted
      // genesis commits. A browser client mock cannot invent that authority.
      throw new Error("account registration requires a native authenticated Account Authority fixture");
    }

    if (url.pathname === "/_arkret/gate/account/logout") {
      validateGateLogoutRequest(route);
      // This models the signed browser transport, not the authority's ledger.
      return json(route, { revoked: true });
    }

    if (
      url.pathname === "/_arkret/gate/account/session-grants/revoke" &&
      route.request().method() === "POST"
    ) {
      validateMockSchema("schemas/account-operations.schema.json#/$defs/session_revoke_request_body", route.request().postDataJSON());
      resetCommittedCuts();
      return json(route, { revoked_count: 1, revoked_session_grant_ids: [] });
    }

    if (
      url.pathname === "/_arkret/self/account/subscribe" &&
      route.request().method() === "POST"
    ) {
      if (options.demoSearchPolicy?.() && !policyDemo) {
        if (!options.demoNotification || !demoNative.ids.review || options.demoEventRedaction) {
          throw new Error("Search Policy requires the independent signed board Message fixture");
        }
        const starts = Date.now() + 90_000;
        const policy = {
          id: "ak:policy:0198ff00-0000-7000-8000-000000000001",
          schema: "ak.schema.policy.v1", realm_id: DEMO_REALM,
          policy_kind: "retention", default_effect: "allow",
          created_by: { kind: "account", account_id: demoNative.identity.account_id },
          created_at: "2026-09-19T00:00:00.000Z",
          not_before: new Date(starts).toISOString(),
          expires_at: new Date(starts + 15_000).toISOString(),
          rules: [{ rule_key: "read", kind: "action", effect: "deny", actions: ["ak.strand.read"],
            resources: [{ kind: "strand", realm_id: DEMO_REALM, resource_ref: demoNative.ids.review }] }],
        };
        policyDemo = nativeRealm(9, "Arkret Demo Realm", true, false, false, true, false, policy);
        if (canonicalJson(policyDemo.committed_events.slice(0, demoNative.committed_events.length))
          !== canonicalJson(demoNative.committed_events)) {
          throw new Error("Search Policy changed an existing signed source");
        }
        nativeFixtures.set(DEMO_REALM, policyDemo);
        for (const full of policyDemo.committed_events.slice(demoNative.committed_events.length)) {
          projectionEvents.push(structuredClone(full.event));
        }
      }
      if (options.demoEventRedaction?.() && !croppedDemo) {
        if (!options.demoNotification) throw new Error("Event crop requires a signed demo Message");
        croppedDemo = nativeRealm(9, "Arkret Demo Realm", true,
          options.emptyBoard ?? false, false, true, true);
        if (canonicalJson(croppedDemo.committed_events.slice(0, demoNative.committed_events.length))
          !== canonicalJson(demoNative.committed_events)) {
          throw new Error("Event crop changed an existing signed source");
        }
        nativeFixtures.set(DEMO_REALM, croppedDemo);
        for (const full of croppedDemo.committed_events.slice(demoNative.committed_events.length)) {
          projectionEvents.push(structuredClone(full.event));
        }
      }
      const parameters = route.request().postDataJSON();
      validateMockSchema("schemas/account-subscribe-frame.schema.json#/$defs/account_subscribe_parameters", parameters);
      const catchup = parameters.catchup_requested === true;
      const filter = parameters.filter ?? {};
      const requestedRealms: string[] | undefined = filter.realm_ids;
      const selectedStreams = filter.stream_refs as Array<{ kind: string; realm_id?: string }> | undefined;
      const scope = canonicalJson(filter);
      const after = parameters.after ?? null;
      const replaceFilter = parameters.filter_replaced === true;
      if (after !== null && !accountContinuation.accepts(after, scope, replaceFilter)) {
        const descriptor = reasonDescriptor("cursor_integrity_invalid");
        const mapping = mockOperationErrorMapping.operations.find(
          operation => operation.operation === "ak.self.account.stream.subscribe.v1",
        );
        if (!mapping?.operation_specific.includes(descriptor.reason_code!)) {
          throw new Error("Account continuation integrity failure is not registered");
        }
        const problem = {
          ...mockProblemFields(descriptor),
          detail: "Account cursor is unknown or does not match this filter.",
        };
        validateClosedMockProblem(descriptor, descriptor.http_status, problem, "application/problem+json");
        return route.fulfill({
          status: descriptor.http_status,
          contentType: "application/problem+json",
          body: JSON.stringify(problem),
        });
      }
      if (after !== null && !replaceFilter) {
        await new Promise((resolve) => setTimeout(resolve, 5_000));
      }
      const demoProjectionEvents = projectionEvents.filter(
        (event) => eventRealmId(event) === DEMO_REALM,
      );
      const frame = {
        kind: "delta",
        realms_page: {
          ...Object.fromEntries(
            createdRealms.map((realm) => [
              realm.id,
              {
                state_at_window_start: {
                  actor_profiles: [],
                  realm_metadata: {
                    purpose: "collaboration",
                    title: realm.title,
                    summary: realm.summary,
                  },
                },
                summary: { joined_member_count: 1 },
                committed_events: projectionEvents
                  .filter((event) => eventRealmId(event) === realm.id)
                  .map(committedEventView),
                unread_notifications: {
                  notification_count: 0,
                  highlight_count: 0,
                },
              },
            ]),
          ),
          ...(options.includePrincipalControlRealm
            ? {
                [PRINCIPAL_CONTROL_REALM]: {
                  summary: { joined_member_count: 1 },
                  committed_events: [],
                  unread_notifications: {
                    notification_count: 0,
                    highlight_count: 0,
                  },
                },
              }
            : {}),
          ...(includeDemoRealms
            ? {
                [DEMO_REALM]: {
                  state_at_window_start: {
                    actor_profiles: [],
                    realm_metadata: {
                      purpose: "collaboration",
                      title: "Arkret Demo Realm",
                      summary: "Shared demo Realm served by mocked server",
                    },
                  },
                  summary: { joined_member_count: 2 },
                  // `realm_sync_entry` carries a `member_roster`, not a bare
                  // `members` array: the roster is the closed shape the client
                  // reads (`sync_engine` folds `member_roster.members`), and
                  // each entry names a complete ActorId.
                  member_roster: {
                    members: [
                      {
                        actor_id: accountActorId,
                        membership: "join",
                      },
                      {
                        actor_id: { kind: "account", account_id: demoNative.managed_agent.account_id },
                        membership: "join",
                      },
                    ],
                    has_more: false,
                  },
                  committed_events: demoProjectionEvents.map(committedEventView),
                  unread_notifications: {
                    notification_count: 0,
                    highlight_count: 0,
                  },
                },
                [CHILD_REALM]: {
                  state_at_window_start: {
                    actor_profiles: [],
                    realm_metadata: {
                      purpose: "collaboration",
                      title: "Launch Realm",
                      summary: "Board and discussion scope",
                    },
                  },
                  summary: { joined_member_count: 1 },
                  committed_events: [],
                  unread_notifications: {
                    notification_count: 0,
                    highlight_count: 0,
                  },
                },
                [GRANDCHILD_REALM]: {
                  state_at_window_start: {
                    actor_profiles: [],
                    realm_metadata: {
                      purpose: "collaboration",
                      title: "Launch Deep Realm",
                      summary: "Related scope fixture",
                    },
                  },
                  summary: { joined_member_count: 1 },
                  committed_events: [],
                  unread_notifications: {
                    notification_count: 0,
                    highlight_count: 0,
                  },
                },
              }
            : {}),
          ...(includeLowFloorRealm
            ? {
                [LOW_FLOOR_REALM]: {
                  state_at_window_start: {
                    actor_profiles: [],
                    realm_metadata: {
                      purpose: "collaboration",
                      title: "Low floor fixture Realm",
                      summary:
                        "Mocks the live first-account PCR floor advisory condition",
                    },
                  },
                  summary: { joined_member_count: 1 },
                  committed_events: [],
                  unread_notifications: {
                    notification_count: 0,
                    highlight_count: 0,
                  },
                },
              }
            : {}),
        },
        to_device: {
          deliveries: [],
          has_more: false,
        },
        account_data: {
          events: structuredClone(acceptedAccountDataEvents),
          ...(inviteDeliveryContent ? { station_cas: { upserts: [{
            account_data_key: "ak.account.invite_delivery", revision: 1,
            content: inviteDeliveryContent, updated_at: inviteDeliveryContent.updated_at,
          }], removals: [] } } : {}),
        },
        device_lists: { changed_ids: [], left_ids: [] },
        notifications: {
          // The SDK fixture supplies closed deltas and their actual accepted
          // source binding; do not reconstruct protocol fields in this mock.
          deltas: includeDemoRealms && options.demoNotification
            ? structuredClone(demoNative.notification_deltas ?? [])
            : [],
        },
      };
      for (const [realmId, entry] of Object.entries(frame.realms_page)) {
        const fixture = nativeFixtures.get(realmId);
        if (fixture) {
          Object.assign(entry, structuredClone(fixture.account_entry));
          const purpose = fixture.committed_events[0]?.event.payload?.object?.purpose;
          if (entry.state_at_window_start?.realm_metadata && ["collaboration", "direct_conversation"].includes(purpose)) {
            entry.state_at_window_start.realm_metadata.purpose = purpose;
          }
        }
      }
      const realmList = inksonWire("mock-realm-list", {
        fixtures: Array.from(nativeFixtures.values()).filter(nativeReadable)
          .filter((fixture) => Object.hasOwn(frame.realms_page, String(fixture.snapshot.manifest.realm_id))),
      });
      for (const realmId of Object.keys(frame.realms_page)) {
        if (
          (requestedRealms && !requestedRealms.includes(realmId)) ||
          (selectedStreams && !selectedStreams.some((stream) => stream.kind === "realm" && stream.realm_id === realmId))
        ) delete frame.realms_page[realmId];
      }
      // Re-deliver the native complete cut, including every held Full, when a
      // known continuation missed accepted writes. Never infer current from a
      // cursor or trim a signed window into an unverifiable partial slice.
      const completeFrame = { ...frame, realm_list: realmList };
      const continuation = accountContinuation.deliver(after, scope, canonicalSha256(completeFrame));
      const frames = [
        continuation.changed
          ? { ...completeFrame, cursor: continuation.cursor }
          : { kind: "delta", cursor: continuation.cursor },
        ...(catchup ? [{ kind: "catchup_complete", cursor: continuation.cursor }] : []),
      ];
      frames.forEach((value) =>
        validateMockSchema("schemas/account-subscribe-frame.schema.json", value),
      );
      const body = `${frames.map(canonicalJson).join("\n")}\n`;
      // Register before sending headers; resolve only after actual fulfillment.
      // A non-catchup consumer may cancel its body after the first valid delta.
      const delivered = Promise.resolve().then(async () => {
        await route.fulfill({ status: 200, contentType: "application/x-ndjson", body });
        return body;
      });
      deliveredAccountBodies.set(route.request(), delivered);
      await delivered;
      // Only completed fulfillment is observable. Installation is independently
      // proved by the new cut's visible content or exact durable UI cursor.
      options.observeAccountSubscribe?.(body, url);
      return;
    }

    if (
      url.pathname === "/_arkret/self/realm-joins/preview" &&
      route.request().method() === "POST" &&
      options.invitePreview !== undefined
    ) {
      const body = await route.request().postDataJSON();
      expect(body.target.realm_id).toBe(invitedRealmId);
      expect(body.target.invite_id).toBe(DEMO_INVITE_ID);
      invitePreviewAttempts += 1;
      await options.beforeInvitePreviewResponse?.(page);
      if (options.invitePreview === "restricted") {
        return mockProblem(route, "not_found", "resource not found");
      }
      if (options.invitePreview === "retry_once" && invitePreviewAttempts === 1) {
        return mockProblem(route, "temporarily_unavailable", "preview is temporarily unavailable");
      }
      return json(route, {
        request_id: body.request_id,
        authority_bundle: inviteAuthorityBundle(),
        preview: {
          realm_id: invitedRealmId,
          join_rule: "invite",
          mls_activated: false,
          history_access: "all_history_for_current_members",
          governance_generation: "0",
          display_name: "Preview-only Realm",
        },
      });
    }

    if (
      url.pathname === "/_arkret/self/realm-joins/prepare" &&
      route.request().method() === "POST" &&
      options.invitePreview !== undefined
    ) {
      const body = await route.request().postDataJSON();
      expect(body.target.realm_id).toBe(invitedRealmId);
      expect(body.target.invite_id).toBe(DEMO_INVITE_ID);
      const authorityBundle = inviteAuthorityBundle();
      return json(route, {
        request_id: body.request_id,
        authority_bundle: authorityBundle,
        mls_activated: false,
      });
    }

    if (
      url.hostname === "directory.example" &&
      url.pathname === "/_arkret/find/directory/realms/search" &&
      route.request().method() === "POST"
    ) {
      expect(mockOperationForRequest(route.request().method(), new URL(route.request().url()).pathname).operation_id).toBe("ak.find.directory.realm.read.search.v1");
      expect(url.search).toBe("");
      validateMockSchema("schemas/directory-operations.schema.json#/$defs/directory_search_realms_request_body", await contractRequestBody(route));
      return json(route, {
        // Realm creation does not opt the resource into a Directory. No public
        // metadata was imported by a private deployment maintainer, so empty
        // results are required without reviving the retired ingest protocol.
        realms: [],
        has_more: false,
      });
    }

    if (
      url.pathname === "/_arkret/open/invite-locators/resolve" &&
      route.request().method() === "POST"
    ) {
      expect(url.search).toBe("");
      const body = await route.request().postDataJSON();
      expect(body.locator_token).toBeTruthy();
      return json(
        route,
        inksonWire("principal-locator", {
          locator_ref_digest: "sha256:" + createHash("sha256").update(body.locator_token).digest("hex"),
          subject_id: "ak:did_core:web:carol.example",
        }),
      );
    }

    if (
      url.hostname === "directory.example" &&
      url.pathname === "/_arkret/find/directory/realms/resolve" &&
      route.request().method() === "POST"
    ) {
      expect(mockOperationForRequest(route.request().method(), new URL(route.request().url()).pathname).operation_id).toBe("ak.find.directory.realm.read.resolve.v1");
      expect(url.search).toBe("");
      validateMockSchema("schemas/directory-operations.schema.json#/$defs/directory_resolve_realm_request_body", await contractRequestBody(route));
      return json(route, directoryRealmResolution());
    }

    if (
      url.hostname === "directory.example" &&
      url.pathname === "/_arkret/find/directory/describe" &&
      route.request().method() === "GET"
    ) {
      expect(mockOperationForRequest(route.request().method(), new URL(route.request().url()).pathname).operation_id).toBe("ak.find.directory.read.describe.v1");
      expect(url.search).toBe("");
      expect(route.request().postData()).toBeNull();
      return json(route, directoryServiceDescribe());
    }

    if (
      url.pathname === "/_arkret/self/committed-events/subscribe" &&
      route.request().method() === "POST"
    ) {
      const epoch = committedCutEpoch;
      const parameters = route.request().postDataJSON();
      validateMockSchema("schemas/committed-event-subscribe-frame.schema.json#/$defs/events_subscribe_parameters", parameters);
      const requestedStreams: Array<{kind: string, realm_id: string}> = parameters.stream_refs ?? [];
      requestedStreams
        .sort((left,right) => canonicalJson(left).localeCompare(canonicalJson(right)));
      const requestedRealms = requestedStreams.map(stream => stream.realm_id);
      const requestedActors: string[] = (parameters.actor_ids ?? []).map((value: unknown) => {
        validateMockSchema("schemas/common-ids.schema.json#/$defs/actor_id", value);
        return canonicalJson(value);
      }).sort();
      if (requestedRealms.length === 0 && requestedActors.length === 0) {
        throw new Error("committed Event subscription requires an explicit selector");
      }
      const selected = Array.from(nativeFixtures.values()).filter(nativeReadable)
        .filter(fixture => canonicalJson(fixture.invite_recipient?.identity.account_id ?? fixture.identity.account_id) === canonicalJson(accountId))
        .filter(fixture => requestedRealms.length === 0 || requestedRealms.includes(String(fixture.snapshot.manifest.realm_id)));
      if (selected.length === 0 || requestedStreams.some(stream => !selected.some(fixture =>
        fixture.snapshot.manifest.visible_stream_heads.some((head: any) => canonicalJson(head.stream_ref) === canonicalJson(stream))))) {
        return mockProblem(route, "capability_denied", "The requested event stream is not available to this account.");
      }
      for (const fixture of selected) {
        if (inksonWire<{ verified: boolean }>("mock-realm-verify", fixture).verified !== true) {
          throw new Error("committed Event source failed native verification");
        }
      }
      const cuts = selected
        .map(fixture => ({ realm_id: fixture.snapshot.manifest.realm_id, snapshot_id: fixture.snapshot.manifest.snapshot_id }))
        .sort((left, right) => String(left.realm_id).localeCompare(String(right.realm_id)));
      const selector = { account_id: accountId, device_id: currentDeviceId, stream_refs: requestedStreams, actor_ids: requestedActors };
      const scope = JSON.stringify(selector);
      const cut = { ...selector, cuts };
      const cursor = `ak:cursor:e2e-events-${canonicalSha256(cut).replace(/^sha256:/, "")}`;
      const catchup = parameters.catchup_requested === true;
      const after = parameters.after ?? null;
      if (catchup && after === null) throw new Error("committed Event catchup requires an issued after cursor");
      const previous = after === null ? undefined : issuedCommittedCuts.get(after);
      if (after !== null && previous?.scope !== scope) {
        throw new Error("committed Event replay from this cursor is not implemented");
      }
      const facts = new Map(selected.map(fixture => [String(fixture.snapshot.manifest.realm_id),
        fixture.committed_events.filter(full =>
          (requestedStreams.length === 0 || requestedStreams.some(stream => canonicalJson(stream) === canonicalJson(full.commit.stream_ref)))
          && (requestedActors.length === 0 || requestedActors.includes(canonicalJson(full.event.actor_id)))),
      ]));
      const replay: Array<Record<string, any>> = [];
      if (catchup && previous) {
        if (facts.size !== previous.facts.size || [...previous.facts.keys()].some(realm => !facts.has(realm))) {
          throw new Error("committed Event replay source set changed");
        }
        for (const [realm, current] of facts) {
          const prior = previous.facts.get(realm)!;
          if (canonicalJson(current.slice(0, prior.length)) !== canonicalJson(prior)) {
            throw new Error("committed Event replay source is not an extension of the issued cut");
          }
          replay.push(...current.slice(prior.length));
        }
      }
      await new Promise((resolve) => setTimeout(resolve, 5_000));
      if (epoch !== committedCutEpoch) return route.abort("aborted");
      const frames = [
        ...replay.map(full => ({ kind: "committed_event", payload: structuredClone(full) })),
        { kind: "checkpoint", cursor,
          ...(after === null && requestedStreams.length > 0 ? { stream_heads: selected.flatMap(fixture =>
            fixture.snapshot.manifest.visible_stream_heads.filter((head: any) => requestedStreams.some(stream => canonicalJson(stream) === canonicalJson(head.stream_ref)))) } : {}) },
        ...(catchup ? [{ kind: "catchup_complete", cursor }] : []),
      ];
      frames.forEach(frame => validateMockSchema("schemas/committed-event-subscribe-frame.schema.json", frame));
      issuedCommittedCuts.set(cursor, { scope, facts: structuredClone(facts) });
      while (issuedCommittedCuts.size > committedCutBudget) issuedCommittedCuts.delete(issuedCommittedCuts.keys().next().value!);
      return route.fulfill({
        status: 200,
        contentType: "application/x-ndjson",
        body: `${frames.map(canonicalJson).join("\n")}\n`,
      });
    }

    if (
      url.pathname === "/_arkret/self/streams/scan" &&
      route.request().method() === "POST"
    ) {
      const requestBody = (await route.request().postDataJSON()) as Record<
        string,
        unknown
      >;
      const requestedRealm =
        String((requestBody.stream_ref as Record<string, unknown>).realm_id);
      if (requestedRealm === CURRENT_ASSISTANT_PCR && options.seedDefaultActiveAgent !== false) {
        const afterPosition = typeof requestBody.after_position === "number" ? requestBody.after_position : null;
        const limit = typeof requestBody.limit === "number" ? requestBody.limit : 100;
        const all = [
          demoNative.managed_agent.genesis,
          demoNative.managed_agent.provision,
          demoNative.managed_agent.runtime_authorization,
          ...Array.from(lifecycleCommits.values()).map(({ event, commit }) => ({
            commit,
            event_disclosure: { status: "disclosed" },
            event,
          })),
        ].filter((row: any) => afterPosition === null || row.commit.stream_position > afterPosition);
        const page = all.slice(0, limit);
        return json(route, {
          committed_events: page,
          has_more: all.length > page.length,
          ...(all.length > page.length ? { next_after_position: page.at(-1)!.commit.stream_position } : {}),
        });
      }
      const fixture = nativeFixtures.get(requestedRealm);
      if (!fixture || !nativeReadable(fixture)) return json(route, {
        ...mockProblemFields(streamScanNotFoundDescriptor),
        detail: "committed stream not found",
      }, streamScanNotFoundDescriptor.http_status, "application/problem+json");
      return json(route, inksonWire("mock-realm-scan", { fixture, request: requestBody }));
    }

    const committedEventMatch = url.pathname.match(
      /^\/_arkret\/self\/committed-events\/([^/]+)$/,
    );
    if (committedEventMatch && route.request().method() === "GET") {
      const requestedEventId = decodeURIComponent(committedEventMatch[1]);
      // Recovery authority reads the exact founding PCR unit, separately from
      // the collaboration Realm's committed stream and Account baseline.
      for (const fixture of [demoNative, INVITED_NATIVE_FIXTURE, ...nativeFixtures.values()]) {
        const source = [fixture.source_create, fixture.source_authorization,
          fixture.invite_recipient?.source_create, fixture.invite_recipient?.source_authorization,
          fixture.managed_agent.genesis, fixture.managed_agent.runtime_authorization,
          fixture.managed_agent.provision,
        ].filter((full): full is Record<string, any> => full !== undefined).find(
          full => full.event.event_id === requestedEventId,
        );
        if (source) return json(route, source);
      }
      let index = projectionEvents.findIndex(
        (event) => event.event_id === requestedEventId,
      );
      if (index < 0) {
        const pending = await hasPendingRealmCreate(page, requestedEventId, accountId, currentDeviceId);
        // A submit may complete while the readonly holder snapshot is inspected.
        // Prefer its exact accepted source to an earlier local pending state.
        index = projectionEvents.findIndex(event => event.event_id === requestedEventId);
        if (index < 0) {
          if (!pending) throw new Error(`native committed Event resource has no exact accepted source for ${requestedEventId}`);
          const descriptor = committedEventNotFoundDescriptor;
          const problem = {
            ...mockProblemFields(descriptor),
            detail: "The pending Realm Create has not been accepted by this fixture Station.",
          };
          validateClosedMockProblem(descriptor, descriptor.http_status, problem, "application/problem+json");
          return json(route, problem, descriptor.http_status, "application/problem+json");
        }
      }
      return json(route, committedEventView(projectionEvents[index], index));
    }

    // invite-addressing.md §7 — `ak.self.invites.command.dispatch.v1`. The client
    // hands private evidence and either the signed Event or its accepted InviteId to its OWN
    // Station; it never signs federation material and never calls the
    // peer surface. The response is the closed `invite_delivery_response_body`: §5.1
    // keeps the low-trust tier opaque (`deferred`, no `disclosed_outcome`) and
    // only lets the high-trust tier disclose `delivered | blocked`.
    if (
      url.pathname === "/_arkret/self/invites/dispatch" &&
      route.request().method() === "POST"
    ) {
      const requestBody = ((await contractRequestBody(route)) ?? {}) as Record<
        string,
        unknown
      >;
      const evidence = (requestBody.introduction_evidence ?? {}) as {
        kind?: string;
      };
      expect(route.request().headers()["idempotency-key"]).toBeTruthy();
      if (evidence.kind === "locator_ref") {
        const locator = (evidence as { principal_locator?: Record<string, unknown> }).principal_locator;
        if (!locator || "service_resolution" in requestBody) throw new Error("invalid locator route");
        expect(requestBody.invite_address).toEqual({account_id: locator.account_id});
        if (requestBody.signed_invite_event) {
          const event = requestBody.signed_invite_event as Record<string, any>;
          expect(requestBody.invite_id).toBeUndefined();
          expect(event.kind).toBe("ak.invite.create");
          expect(event.payload.invitee_account_id).toEqual(locator.account_id);
          const delivery = {kind: "locator_ref", principal_locator_digest: canonicalSha256(locator)};
          expect(event.payload.introduction_evidence_digest).toBe(canonicalSha256(delivery));
          expect(event.payload.introduction_evidence).toBeUndefined();
          if (!projectionEvents.some(item => item.event_id === event.event_id)) projectionEvents.push(event);
        } else expect(requestBody.invite_id).toBeTruthy();
      }
      const highTrust = [
        "locator_ref",
        "consent_grant",
        "shared_realm",
      ].includes(evidence.kind ?? "");
      return json(route, {
        status: highTrust ? "accepted" : "deferred",
        ...(highTrust ? { disclosed_outcome: "delivered" } : {}),
        received_at: "2026-06-13T00:00:00.000Z",
      });
    }

    if (url.pathname === "/_arkret/self/current-state/exact" && route.request().method() === "POST") {
      const request = route.request().postDataJSON();
      const fixture = nativeFixtures.get(String(request.stream_ref.realm_id));
      if (request.selector.kind === "strand_watch") {
        const target = { realmId: String(request.stream_ref.realm_id), strandId: String(request.selector.strand_id) };
        const account = fixture?.invite_recipient?.identity.account_id ?? fixture?.identity.account_id;
        const readable = fixture && nativeReadable(fixture) && account
          && canonicalJson(request.selector.watcher_actor_id) === canonicalJson({ kind: "account", account_id: account })
          && fixture.snapshot.page.entries.some((row: Record<string, any>) => row.selector.kind === "strand"
            && row.selector.strand_id === request.selector.strand_id && row.value.state === "active"
            && (row.value.scope_circle_id === null || row.value.scope_circle_id === undefined));
        if (!readable) {
          const descriptor = watchReadErrorDescriptor("not_found");
          return json(route, {
            ...mockProblemFields(descriptor),
            detail: "The exact self watch observation is unavailable in this fixture.",
          }, descriptor.http_status, "application/problem+json");
        }
        const current = inksonWire("mock-exact-current", { fixture, request });
        const { gate, failure } = watchReads.begin(target);
        gate?.enter();
        if (gate) await gate.wait;
        if (failure) {
          const descriptor = watchReadErrorDescriptor(failure.code);
          return json(route, {
            ...mockProblemFields(descriptor),
            detail: "The exact self watch observation is unavailable in this fixture.",
          }, descriptor.http_status, "application/problem+json");
        }
        return json(route, current);
      }
      if (!fixture || !nativeReadable(fixture)) throw new Error("exact current request has no readable native Realm");
      return json(route, inksonWire("mock-exact-current", { fixture, request }));
    }

    const realmStreams = url.pathname.match(/^\/_arkret\/self\/realms\/([^/]+)\/streams$/);
    if (realmStreams && route.request().method() === "GET") {
      const fixture = nativeFixtures.get(decodeURIComponent(realmStreams[1]));
      if (!fixture || !nativeReadable(fixture)) {
        const descriptor = realmStreamsNotFoundDescriptor;
        return json(route, {
          ...mockProblemFields(descriptor),
          detail: "The requested Realm is unavailable to this fixture caller.",
        }, descriptor.http_status, "application/problem+json");
      }
      // Current fixtures fit one page. Never silently truncate an expanded
      // fixture or pretend that its unreadable streams have an empty floor.
      expect(url.searchParams.has("cursor")).toBe(false);
      return json(route, inksonWire("mock-realm-streams", {
        fixture, limit: Number(url.searchParams.get("limit") ?? "500"),
      }));
    }

    if (url.pathname === "/_arkret/self/realm-state-snapshots/head/resolve" && route.request().method() === "POST") {
      const fixture = nativeFixtures.get(route.request().postDataJSON().stream_ref.realm_id);
      return fixture && nativeReadable(fixture) ? json(route, fixture.snapshot) : snapshotUnavailable(route);
    }
    if (/^\/_arkret\/self\/realm-state-snapshots\/[^/]+$/.test(url.pathname) && route.request().method() === "GET") {
      if (url.search) return mockProblem(route, "invalid_request", "snapshot ref does not accept a query", "param_invalid");
      const snapshotId = decodeURIComponent(url.pathname.split("/").at(-1) ?? "");
      const fixture = Array.from(nativeFixtures.values()).find(candidate => candidate.snapshot.manifest.snapshot_id === snapshotId);
      return fixture && nativeReadable(fixture) ? json(route, fixture.snapshot) : snapshotUnavailable(route);
    }
    if (url.pathname === "/_arkret/self/signer-keys/resolve" && route.request().method() === "POST") {
      const request = await route.request().postDataJSON();
      const fixture = nativeFixtures.get(request.stream_ref.realm_id);
      // The submitter can verify its own decline receipt after the invite closes.
      // A historical query for that receipt does not grant access to the Realm.
      const ownDeclines = fixture?.committed_events.filter(({ event }) =>
        event.kind === "ak.invite.cancel" && event.payload?.target_state === "rejected"
        && canonicalJson(event.actor_id) === canonicalJson(CURRENT_ACCOUNT_ACTOR_ID));
      const verifyingOwnDecline = Array.isArray(request.queries) && request.queries.length > 0
        && request.queries.every((query: Record<string, any>) =>
          query.verification_mode === "historical_event"
          && ownDeclines?.some(({ event }) => event.event_id === query.committed_event_ref?.event_id));
      if (!fixture || (!nativeReadable(fixture) && !verifyingOwnDecline)) {
        return mockProblem(route, "not_found", "not found");
      }
      if ("recipient_account_id" in request || "recipient_actor_id" in request) {
        return mockProblem(route, "schema_violation", "Signer recipients are bound by the authenticated invocation");
      }
      if (!nativeSignerRecipientMatches(fixture, CURRENT_ACCOUNT_ID)) {
        return mockProblem(route, "capability_denied", "Signer key query is not authorized for this recipient");
      }
      // Cache only identical source facts and query bindings. Request IDs are
      // correlation, while every historical proof still reaches the verifier.
      const { request_id, ...binding } = request;
      // This is an internal cache key, never signed or sent on the wire.
      // Property-order differences may miss the cache but cannot merge facts.
      const cacheKey = JSON.stringify({ fixture, binding });
      let outcome = historicalSignerResponses.get(cacheKey);
      if (!outcome) {
        outcome = inksonWire<Record<string, any>>("mock-realm-signer-keys", { fixture, request });
        historicalSignerResponses.set(cacheKey, outcome);
      }
      return json(route, { ...structuredClone(outcome), request_id });
    }
    if (url.pathname === "/_arkret/self/account/current-principal" && route.request().method() === "GET") {
      return json(route, inksonWire("mock-current-principal", { fixture: DEMO_REALM_FIXTURE }));
    }
    if (
      url.pathname === "/_arkret/self/authz/effective-grants/resolve" &&
      route.request().method() === "POST"
    ) {
      return json(route, {
        // This install has no accepted capability-grant current row. A legacy
        // display grant cannot stand in for the required {grant, revision}.
        grants: [],
        has_more: false,
        state_digest: `sha256:${createHash("sha256").update("[]").digest("hex")}`,
        evaluated_at: "2026-04-28T12:00:00.000Z",
      });
    }

    if (
      url.pathname === "/_arkret/self/contacts" &&
      route.request().method() === "GET"
    ) {
      return json(route, {
        contacts: [
          ...ceremonyRows(),
          ...outgoingContactRows,
          ...(options.includeDemoContacts !== false && (!ceremony || canonicalJson(ceremony.requester.account_id) !== canonicalJson(BOB_ACCOUNT_ID)) ? [{
            peer: {
              kind: "human",
              account_id: BOB_ACCOUNT_ID,
            },
            state: "accepted",
            request_event_id:
              "ak:event:AUftf_3k2fRKMG0NFlHe5iEMBOUpxMwYMRu-yhMJl-yz",
            response_event_id:
              "ak:event:ASZZoDGudNfXFZynKh4xcEpb5d8kLZQXRpycxlg1qyW-",
            granted_to_peer_scopes: ["direct_message", "invite"],
            granted_by_peer_scopes: ["direct_message", "invite"],
            bidirectional_scopes: ["direct_message", "invite"],
            next_prepare_input: {
              contact_round_digest:
                "sha256:1111111111111111111111111111111111111111111111111111111111111111",
              revision: 2,
              predecessor_event_id:
                "ak:event:ASZZoDGudNfXFZynKh4xcEpb5d8kLZQXRpycxlg1qyW-",
            },
            direct_conversation: {
              realm_id: DIRECT_BOB_REALM,
              main_strand_id: DIRECT_BOB_STRAND,
              binding_event_id:
                "ak:event:AQmnyvvBmKOWOEOSD2rAYsVBQn6vJ_wdbdUY8CKUGB5c",
              state: "found",
            },
            contact_agents: [
              {
                actor_id: { kind: "account", account_id: BOB_HELPER_ACCOUNT_ID },
                controller_account_id: BOB_ACCOUNT_ID,
                display_name: "Bob Helper",
                agent_slug: "helper",
                avatar_blob_ref: DEMO_BLOB_REF,
                direct_conversation: {
                  realm_id: DIRECT_BOB_HELPER_REALM,
                  main_strand_id: DIRECT_BOB_HELPER_STRAND,
                  binding_event_id:
                    "ak:event:ARhOgV4T1qZleEVITbO4iNd_ggoy771-VwFQBRHzRm4x",
                  state: "found",
                },
              },
            ],
          }] : []),
          ...(options.includeDemoContacts !== false ? [{
            peer: {
              kind: "human",
              account_id: {
                principal_id: "ak:did_core:web:carol.example",
                station_id: CURRENT_STATION_ID,
              },
            },
            state: "pending_outgoing",
            request_event_id:
              "ak:event:AeuYGIMbDLHP-zzs9g6vzWrgtPNhcol9h_doKgtHxKqd",
            granted_to_peer_scopes: ["invite"],
            granted_by_peer_scopes: [],
            bidirectional_scopes: [],
          }] : []),
        ],
        has_more: false,
      });
    }

    if (url.pathname === "/_arkret/self/contacts/prestate/resolve" && route.request().method() === "POST") {
      const query = ((await contractRequestBody(route)) ?? {}) as Record<string, unknown>;
      return json(route, prestate(query));
    }
    const contactKey = route.request().headers()["idempotency-key"];
    if (
      url.pathname === "/_arkret/self/contacts/request" &&
      route.request().method() === "POST"
    ) {
      const requestBody = ((await contractRequestBody(route)) ?? {}) as Record<
        string,
        unknown
      >;
      return json(route, contactOutcome("request", requestBody, contactKey));
    }

    if ((url.pathname === "/_arkret/self/contacts/reject" ||
         url.pathname === "/_arkret/self/contacts/scope/update") &&
        route.request().method() === "POST") {
      const body = ((await contractRequestBody(route)) ?? {}) as Record<string, unknown>;
      return json(route, contactOutcome(
        url.pathname.endsWith("/reject") ? "reject" : "scope_update", body, contactKey));
    }

    // Accept an incoming Contact request.
    if (
      url.pathname === "/_arkret/self/contacts/respond" &&
      route.request().method() === "POST"
    ) {
      const body = ((await contractRequestBody(route)) ?? {}) as Record<
        string,
        unknown
      >;
      return json(
        route,
        contactOutcome("response", body, contactKey),
      );
    }

    // U5 — tombstone / block a contact.
    if (
      url.pathname === "/_arkret/self/contacts/tombstone" &&
      route.request().method() === "POST"
    ) {
      const tombstoneBody = ((await contractRequestBody(route)) ?? {}) as Record<
        string,
        unknown
      >;
      return json(route, contactOutcome("tombstone", tombstoneBody, contactKey));
    }

    // U4 — invite_receive_policy ("who may invite me"). Spec invite-addressing.md
    // §5: GET/SET carry the bare `arkret_sdk::InviteReceivePolicy` (required
    // `schema` + `account_id`, typed enums, trust lists) — no `ok` wrapper.
    if (
      url.pathname === "/_arkret/self/invite-receive-policy" &&
      route.request().method() === "PUT"
    ) {
      // The write response acknowledges the server revision; GET returns the policy.
      const body = await route.request().postDataJSON();
        validateMockSchema("schemas/invite-receive-policy.schema.json", body);
        savedInviteReceivePolicy = structuredClone(body);
      return json(route, { revision: ++inviteReceivePolicyRevision, updated_at: new Date().toISOString() });
    }
    if (
      url.pathname === "/_arkret/self/invite-receive-policy" &&
      route.request().method() === "GET"
    ) {
      return json(route, savedInviteReceivePolicy ?? {
        schema: "ak.schema.invite_receive_policy.v1",
        account_id: { principal_id: accountPrincipalCoreId, station_id: CURRENT_STATION_ID },
        holder_allowed_introduction_kinds: [
          "consent_grant",
          "locator_ref",
          "shared_realm",
        ],
        // Invite-preview cases start with an already delivered holder-private
        // entry under an explicit notify policy; dispatch admission is separate.
        explicit_address_behavior: options.invitePreview !== undefined ? "notify" : "quarantine",
        unknown_invites: "quarantine",
        denied_actor_ids: [
          {
            kind: "account",
            account_id: {
              principal_id: "ak:did_core:web:spammer.example",
              station_id: CURRENT_STATION_ID,
            },
          },
        ],
        disclosure: { high_trust: "outcome", low_trust: "opaque" },
      });
    }

    if (
      url.pathname === "/_arkret/self/direct-conversations/resolve" &&
      route.request().method() === "POST"
    ) {
      const body = ((await contractRequestBody(route)) ?? {}) as Record<
        string,
        unknown
      >;
      const peer = body.peer as {
        kind: "human" | "agent";
        account_id?: Record<string, string>;
        actor_id?: Record<string, unknown>;
        controller_account_id?: Record<string, string>;
      };
      const ownedAgent = peer.kind === "agent" &&
        canonicalJson(peer.actor_id) === canonicalJson({
          kind: "account", account_id: CURRENT_ASSISTANT_ACCOUNT_ID,
        });
      const foreignAgent = peer.kind === "agent" &&
        canonicalJson(peer.actor_id) === canonicalJson({
          kind: "account", account_id: BOB_HELPER_ACCOUNT_ID,
        });
      if (ownedAgent) expect(peer).toEqual({
        kind: "agent", actor_id: { kind: "account", account_id: CURRENT_ASSISTANT_ACCOUNT_ID },
        controller_account_id: CURRENT_ACCOUNT_ID,
      });
      else if (foreignAgent) expect(peer).toEqual({
        kind: "agent", actor_id: { kind: "account", account_id: BOB_HELPER_ACCOUNT_ID },
        controller_account_id: BOB_ACCOUNT_ID,
      });
      else expect(peer).toEqual({ kind: "human", account_id: BOB_ACCOUNT_ID });
      const pairKey = inksonWire<{ pair_key: string }>("direct-conversation-pair-key", {
        trust_domain: "ak:trust_domain:server.local",
        holder: CURRENT_ACCOUNT_ID,
        body,
      }).pair_key;
      return json(route, {
        state: "found",
        coordinates: {
          pair_key: pairKey,
          realm_id: ownedAgent ? DIRECT_OWN_AGENT_REALM
            : foreignAgent ? DIRECT_BOB_HELPER_REALM : DIRECT_BOB_REALM,
          main_strand_id: ownedAgent ? DIRECT_OWN_AGENT_STRAND
            : foreignAgent ? DIRECT_BOB_HELPER_STRAND : DIRECT_BOB_STRAND,
          binding_event_id: ownedAgent
            ? "ak:event:AUsIM7jMWF-QEkZ3Fd8dVqgxiIcM5iASgTtudL5PCcGL"
            : foreignAgent ? "ak:event:ARhOgV4T1qZleEVITbO4iNd_ggoy771-VwFQBRHzRm4x"
              : "ak:event:AQmnyvvBmKOWOEOSD2rAYsVBQn6vJ_wdbdUY8CKUGB5c",
        },
        group_state_event_id: ownedAgent
          ? "ak:event:ASxjW4aTY3IHG1S2ppEjlCLLjAWhegQuSyKadYw7T3oh"
          : "ak:event:AfR_M7E56E86OkxTne77vQ9fmdFkzpnxO_TBqB4ymjKV",
        send_blockers: [],
      });
    }

    if (
      url.pathname === "/_arkret/self/keys/keypackages/upload" &&
      route.request().method() === "POST"
    ) {
      const body = (await route.request().postDataJSON()) as Record<
        string,
        unknown
      >;
      const keyPackages = Array.isArray(body.keypackages)
        ? (body.keypackages as Array<Record<string, unknown>>)
        : [];
      expect(keyPackages.length).toBeGreaterThan(0);
      for (const entry of keyPackages) {
        expect(typeof entry.keypackage_ref).toBe("string");
      }
      return json(route, {
        accepted_count: keyPackages.length,
        keypackage_refs: keyPackages.map((entry) => entry.keypackage_ref),
      });
    }

    if (
      url.pathname === "/_arkret/self/keys/lookup" &&
      route.request().method() === "POST"
    ) {
      const body = ((await contractRequestBody(route)) ?? {}) as Record<
        string,
        unknown
      >;
      expect(Array.isArray(body.device_key_selectors)).toBe(true);
      const requestedDeviceKeys = body.device_key_selectors as Array<{
        account_id: { principal_id: string; station_id: string };
        device_ids: string[];
      }>;
      const original = currentAuthority.source_authorization.event;
      const entry = currentAuthority.identity.endpoint_auth_bundle;
      const generationRef = original.payload.authorized_device_generation;
      if (requestedDeviceKeys.length !== 1 ||
          canonicalJson(requestedDeviceKeys[0].account_id) !== canonicalJson(currentAuthority.identity.account_id) ||
          requestedDeviceKeys[0].device_ids.length !== 1 ||
          requestedDeviceKeys[0].device_ids[0] !== original.payload.device_id) {
        return json(route, {
          device_keys: [],
          failures: requestedDeviceKeys.flatMap(({ account_id, device_ids }) =>
            device_ids.map((device_id) => ({ account_id, device_id, reason_code: "device_result_unavailable" }))),
        });
      }
      // Each lookup returns a fresh observation with a lifetime of at most 30s.
      const attestedAt = new Date().toISOString();
      const deviceProjectionExpiresAt = new Date(Math.min(
        Date.parse(attestedAt) + 30_000,
        projectionDeadline,
        deviceAuthorizationExpiresAt ? Date.parse(deviceAuthorizationExpiresAt) : Infinity,
      )).toISOString();
      return json(route, {
        endpoint_auth_bundles: [entry],
        device_keys: requestedDeviceKeys.map(({ account_id, device_ids }) => ({
          account_id,
          device_keys: Object.fromEntries(device_ids.map((device_id) => [device_id, {
              // The self face carries the Station-verified projection. The
              // origin attestation and its proof stay on the peer face and
              // never reach a client.
              signer_evidence_ref:
                "ak:signer_evidence:AT88HU3Qt_DwuPLx8KnIt6aVhHNiUUDw4dLDtKWWh3hp",
              endpoint_bundle_ref: entry.endpoint_bundle_ref,
              trust_algorithms: original.payload.algorithms,
              device_projection: {
                  device_signing_key_did: original.payload.device_public_key_did,
                  hpke_key: original.payload.hpke_key,
                  device_authorize_event_id: original.event_id,
                  authorized_device_generation: generationRef,
                  authorization_window: {
                    not_before: original.payload.not_before,
                    expires_at: deviceAuthorizationExpiresAt,
                  },
                  attested_at: attestedAt,
                  expires_at: deviceProjectionExpiresAt,
              },
          }])),
        })),
        failures: [],
        device_generations: requestedDeviceKeys.map(({ account_id }) => ({
          account_id,
          generation_state: {
            current_device_generation: generationRef,
          },
        })),
      });
    }

    if (
      url.pathname === "/_arkret/self/account/viewer" &&
      route.request().method() === "GET"
    ) {
      const viewer: Record<string, unknown> = {
        principal_id: accountPrincipalCoreId,
        state: "active",
        profile: {
          id: "ak:actor_profile:AbhO_nhWEZ7jojF3JULUGyzIUTiHNshUWblbkJCr7NbP",
          schema: "ak.schema.actor_profile.v1",
          principal_id: accountPrincipalCoreId,
          realm_id: PRINCIPAL_CONTROL_REALM,
          actor_kind: "user",
          display_name: "inkson",
          created_at: "2026-04-28T12:00:00.000Z",
        },
        devices: accountDeviceSummaries(),
      };
      if (primaryHandle) {
        // `handle_claim_status_view` (`schemas/handle-claim.schema.json`): the
        // signed core sits under `claim`, and the status half — who verified
        // it, when, until when — wraps it. The client reads it that way
        // (`transport::account::primary_handle_from_viewer` filters on
        // `claim.claim.subject_account_id`, `status`, `revocation` and
        // `cache_expires_at`), so a flat claim here is a Realm the panel silently
        // shows as handle-less.
        viewer.primary_handle_claim = handleClaimStatusView(
          primaryHandle,
          accountPrincipalCoreId,
        );
      }
      return json(route, viewer);
    }

    if (
      url.pathname === "/_arkret/self/invite-locators" &&
      route.request().method() === "POST"
    ) {
      expect(route.request().headers()["idempotency-key"]).toBeTruthy();
      const body = await route.request().postDataJSON();
      if (!body.replaces_locator_id) {
        expect(body.ttl_ms).toBe(900_000);
        expect(body.single_use).toBe(false);
      } else {
        expect(body.replaces_locator_id).toBe("ak:invite_locator:01964137-0000-7000-8000-0000000000a1");
        expect(body.ttl_ms).toBeUndefined();
        expect(body.single_use).toBeUndefined();
      }
      return json(route, {
        locator_id: body.replaces_locator_id ? "ak:invite_locator:01964137-0000-7000-8000-0000000000a2" : "ak:invite_locator:01964137-0000-7000-8000-0000000000a1",
        locator_token: body.replaces_locator_id ? "e2e_invite_locator_token_00000002" : "e2e_invite_locator_token_00000001",
        expires_at: "2026-07-27T00:15:00.000Z",
        single_use: false,
      }, 200, "application/json", { "cache-control": "private, no-store" });
    }

    if (url.pathname === "/_arkret/self/invite-locators/revoke" && route.request().method() === "POST") {
      const body = await route.request().postDataJSON();
      return json(route, { locator_id: body.locator_id, revoked_at: "2026-10-20T00:00:00.000Z" });
    }

    if (
      url.pathname === "/_arkret/self/agents" &&
      route.request().method() === "GET"
    ) {
      return json(route, {
        agents: Array.from(personalAgents.keys()).map(projectAgent),
        has_more: false,
      });
    }

    if (
      url.pathname === "/_arkret/self/sidecars/ensure" &&
      route.request().method() === "POST"
    ) {
      // This page fixture has no home-Station reservation or accepted signed context attachment.
      return mockProblem(route, "failed_precondition", "Agent Sidecar could not be ensured", "sidecar_create_denied");
    }

    if (
      url.pathname === "/_arkret/self/sidecars" &&
      route.request().method() === "GET"
    ) {
      return json(route, { sidecars: ownsSidecar ? [sidecarView()] : [], has_more: false });
    }

    if (
      url.pathname.startsWith("/_arkret/self/sidecars/") &&
      route.request().method() === "GET"
    ) {
      if (!ownsSidecar || decodeURIComponent(url.pathname.split("/").at(-1) ?? "") !== sidecarId) {
        return mockProblem(route, "not_found", "Sidecar is not available to this fixture holder.");
      }
      return json(route, sidecarView());
    }

    if (
      url.pathname === "/_arkret/self/agents" &&
      route.request().method() === "POST"
    ) {
      const body = ((await contractRequestBody(route)) ?? {}) as Record<
        string,
        unknown
      >;
      const slug =
        typeof body.slug === "string" && body.slug.trim()
          ? body.slug.trim()
          : "";
      if (!slug) {
        return mockProblem(route, "invalid_request", "slug is required", "param_invalid");
      }
      const key = route.request().headers()["idempotency-key"];
      if (!key) return mockProblem(route, "invalid_request", "Agent provision requires Idempotency-Key", "param_invalid");
      const frozen = canonicalJson(body);
      const previous = provisionRequests.get(key);
      if (previous) {
        if (previous.canonical !== frozen) {
          return mockProblem(route, "duplicate_conflict", "Agent provision changed on retry");
        }
        return json(route, previous.receipt);
      }
      let verified: { controller_account_id: unknown; principal_control_realm_id: string };
      try {
        validateMockSchema("schemas/agent-operations.schema.json#/$defs/agent_provision_request_body", body);
        verified = inksonWire<typeof verified>("mock-agent-provision-verify", body);
      } catch (error) {
        if (!(error instanceof InksonWireFailure) || error.status !== 1) throw error;
        if (error.command === "validate-mock-response") {
          return mockProblem(route, "schema_violation", "Agent provision request must contain the two registered originals");
        }
        if (error.command !== "mock-agent-provision-verify") throw error;
        return mockProblem(route, "signature_invalid", "Agent birth originals failed verification");
      }
      const { controller_account_id, principal_control_realm_id: principalControlRealmId } = verified;
      if (canonicalJson(controller_account_id) !== canonicalJson(accountId)) {
        return mockProblem(route, "invalid_request", "Agent controller differs from Account", "param_invalid");
      }
      if (typeof body.did !== "string" || !body.did.startsWith("did:key:")) {
        return mockProblem(route, "invalid_request", "owned Agent requires did:key", "param_invalid");
      }
      const agentDid = body.did;
      const agentId = didCoreId(agentDid);
      const head = "sha256:" + createHash("sha256").update(agentDid).digest("hex");
      const resolution = { did: agentDid, method_history_head: head, version_id: "synthetic-did-" + head };
      // One controller per fixture. PCR and Agent declarations survive
      // deactivation, while a terminal Agent no longer reserves its slug.
      if (Array.from(personalAgentKeyStates.values()).some(state =>
        state.principal_control_realm_id === principalControlRealmId)) {
        return mockProblem(route, "failed_precondition", "Agent PCR already claimed", "agent_pcr_genesis_declaration_conflict");
      }
      if (personalAgents.has(agentId)) {
        return mockProblem(route, "failed_precondition", "Agent already declared", "agent_provisioning_already_declared");
      }
      if (Array.from(personalAgents.values()).some(existing =>
        existing.slug === slug && existing.lifecycle !== "deactivated")) {
        return mockProblem(route, "duplicate_conflict", "Agent slug already claimed");
      }
      const provisionEvent =
        typeof body.provision_event === "object" &&
        body.provision_event !== null
          ? (body.provision_event as Record<string, unknown>)
          : {};
      const event =
        typeof provisionEvent.event === "object" &&
        provisionEvent.event !== null
          ? (provisionEvent.event as Record<string, unknown>)
          : {};
      const payload =
        typeof event.payload === "object" && event.payload !== null
          ? (event.payload as Record<string, unknown>)
          : {};
      const agent = {
        agent_id: agentId,
        ...(typeof payload.display_name === "string"
          ? { display_name: payload.display_name }
          : {}),
        slug,
        ...(typeof payload.avatar_blob_ref === "string"
          ? { avatar_blob_ref: payload.avatar_blob_ref }
          : {}),
        lifecycle: "active",
        created_at: "2026-07-06T00:00:00.000Z",
        updated_at: "2026-07-06T00:00:00.000Z",
      };
      const keyState = {
        agent_id: agentId,
        controller_account_id: accountId,
        principal_control_realm_id: principalControlRealmId,
        requested_scope: body.requested_scope,
        control_commit_id: mockCommitId([principalControlRealmId, "agent-control-genesis"]),
      };
      const receipt = {
        agent_id: agentId,
        initial_resolution: resolution,
        principal_control_realm_id: principalControlRealmId,
        agent_account_id: { principal_id: agentId, station_id: CURRENT_STATION_ID },
        controller_account_id: accountId,
        station_base_url: url.origin,
        account_authority_base_url: url.origin,
      };
      // No await or observable write before both originals and claims pass.
      personalAgents.set(agentId, agent);
      personalAgentKeyStates.set(agentId, keyState);
      personalAgentGrants.set(agentId, []);
      provisionRequests.set(key, { canonical: frozen, receipt });
      return json(route, receipt);
    }

    const agentGetMatch = url.pathname.match(
      /^\/_arkret\/self\/agents\/([^/]+)$/,
    );
    if (agentGetMatch && route.request().method() === "GET") {
      const agentId = decodeURIComponent(agentGetMatch[1]);
      const agent = personalAgents.get(agentId);
      if (!agent) {
        return mockProblem(route, "not_found", "agent not found");
      }
      const savedKeyState = personalAgentKeyStates.get(agentId);
      if (!savedKeyState || (agentId === activeAssistantId && options.assistantKeyBinding === "missing")) {
        return mockProblem(route, "temporarily_unavailable", "Agent key binding is unavailable");
      }
      const storedKeyState = agentId === activeAssistantId && options.assistantKeyBinding === "mismatched"
        ? { ...savedKeyState, agent_id: "ak:did_core:web:agents.example:other" }
        : savedKeyState;
      return json(route, {
        projection_kind: "controller",
        agent: projectAgent(agentId),
        grants: personalAgentGrants.get(agentId) ?? [],
        key_state: storedKeyState,
      });
    }

    if (
      url.pathname === "/_arkret/gate/account/device-pairings/approve" &&
      route.request().method() === "POST"
    ) {
      const body = await route.request().postDataJSON();
      validateMockSchema("schemas/device-pairing.schema.json#/$defs/account_device_pair_request_body", body);
      const deviceId = body.authorize_event.event.payload.device_id;
      return json(route, {
        device_id: deviceId,
        authorized_event_id:
          "ak:event:AQUeFABQK9MQb8JmkZyP7wD2QfYOSDaCH1LDepfyMD-G",
      });
    }

    // Creation now carries the signed target proof to the approved gate.
    if (
      url.pathname === "/_arkret/gate/account/device-pairings" &&
      route.request().method() === "POST"
    ) {
      const request = route.request().postDataJSON();
      validateMockSchema("schemas/device-pairing.schema.json#/$defs/device_pairing_create_request_body", request);
      expect(request.target_proof.device_id).toBe(request.candidate_pop.endpoint_subject.device_id);
      expect(request.target_proof.account_id).toEqual(request.candidate_pop.account_id);
      return json(route, {
        device_pairing_request_id:
          "ak:device_pairing_request:01964137-0000-7000-8000-0000000000c1",
        pairing_code: "7H2K9M4Q",
        gate_audience_uri: url.origin,
        server_nonce: "Y290ZXN0LXNlcnZlci1wYWlyaW5nLW5vbmNl",
        expires_at: "2099-01-01T00:00:00.000Z",
      });
    }

    if (
      url.pathname === "/_arkret/open/device-pairings/resolve" &&
      route.request().method() === "POST"
    ) {
      return json(route, {
        station_base_url: url.origin,
        device_pairing_request_id:
          "ak:device_pairing_request:01964137-0000-7000-8000-0000000000c1",
        pairing_code: "7H2K9M4Q",
        new_device_public_key: {
          kty: "OKP",
          device_id: "ak:device:01964137-0000-7000-8000-0000000000b2",
          algorithm: "Ed25519",
          key: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
        },
        client_nonce: "Y290ZXN0LWRldmljZS1wYWlyaW5nLW5vbmNl",
        gate_audience_uri: url.origin,
        server_nonce: "Y290ZXN0LXNlcnZlci1wYWlyaW5nLW5vbmNl",
        display_name: "New device",
        device_metadata: { platform: "browser" },
        expires_at: "2099-01-01T00:00:00.000Z",
      });
    }

    if (
      url.pathname === "/_arkret/open/device-pairings/status" &&
      route.request().method() === "POST"
    ) {
      return json(route, {
        state: "authorized",
        device_id: "ak:device:01964137-0000-7000-8000-0000000000b2",
        authorized_event_id:
          "ak:event:AQUeFABQK9MQb8JmkZyP7wD2QfYOSDaCH1LDepfyMD-G",
      });
    }

    if (
      url.pathname === "/_arkret/self/device-messages" &&
      route.request().method() === "GET"
    ) {
      return json(route, {
        deliveries: [],
        has_more: false,
      });
    }

    if (
      url.pathname === "/_arkret/self/device-messages" &&
      route.request().method() === "POST"
    ) {
      return json(route, {
        delivered: {
          [accountPrincipalCoreId]: {
            [currentDeviceId]: {
              device_message_id:
                "ak:device_message:01964137-0000-7000-8000-0000000000d9",
              status: "delivered",
            },
          },
        },
        unknown_devices: {},
      });
    }

    if (
      url.pathname === "/_arkret/self/device-messages/ack" &&
      route.request().method() === "POST"
    ) {
      const body = route.request().postDataJSON();
      const indices: unknown = body?.acknowledged_indices;
      if (typeof body?.acknowledgement_token !== "string" ||
          body.acknowledgement_token.length === 0 || Array.from(body.acknowledgement_token).length > 1024 ||
          Object.keys(body).length !== 2 || !Array.isArray(indices) || indices.length === 0 ||
          indices.length > 100 || indices.some((i, n) =>
            !Number.isInteger(i) || i < 0 || i >= 100 || (n > 0 && i <= indices[n - 1]))) {
        return mockProblem(route, "schema_violation", "Invalid recipient selection");
      }
      return mockProblem(route, "invalid_request", "No page issued", "invalid_ack_token");
    }

    if (
      url.pathname === "/_arkret/self/signals" &&
      route.request().method() === "POST"
    ) {
      const body = await route.request().postDataJSON();
      try {
        validateMockSchema("schemas/service-operation-dtos.schema.json#/$defs/SignalBatchSubmitRequestBody", body);
      } catch {
        return mockProblem(route, "schema_violation", "Invalid Signal batch");
      }
      return json(route, {
        outcomes: body.signals.map((signal: Record<string, any>) => ({
          accepted: true,
          scope_ref: signal.scope_ref,
          envelope_digest: signal.proof.envelope_digest,
          dispatched_recipient_count: 0,
        })),
        server_received_at: new Date().toISOString(),
      });
    }

    if (
      url.pathname === "/_arkret/self/signals/subscribe" &&
      route.request().method() === "GET"
    ) {
      return mockProblem(route, "capability_denied", "No eligible encrypted Signal scope");
    }

    if (
      url.pathname === "/_arkret/edge/push/device-registrations/register" &&
      route.request().method() === "POST"
    ) {
      const registration = route.request().postDataJSON();
      validateMockSchema("schemas/push-operations.schema.json#/$defs/push_register_device_request_body", registration);
      return json(route, {
        revision: Number(registration.event.payload.expected_server_revision) + 1,
        accepted_event_id: registration.event.event_id,
        push_target_id: "ak:pseudonym:push:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        push_registration_handle: "push_e2e_registration_0001",
        expires_at: "2099-01-01T00:00:00.000Z",
      });
    }

    if (
      url.pathname === "/_arkret/edge/push/device-registrations/unregister" &&
      route.request().method() === "POST"
    ) {
      validateMockSchema("schemas/push-operations.schema.json#/$defs/push_unregister_device_request_body", route.request().postDataJSON());
      return route.fulfill({ status: 204 });
    }

    if (
      url.pathname === "/_arkret/self/blobs/upload" &&
      route.request().method() === "POST"
    ) {
      return json(route, {
        blob_ref: DEMO_BLOB_REF,
        size_bytes: 68,
        media_type: "image/jpeg",
      });
    }

    if (
      url.pathname === "/_arkret/self/calls/ice-configurations/resolve" &&
      route.request().method() === "POST"
    ) {
      const body = await route.request().postDataJSON();
      validateMockSchema("schemas/media-operations.schema.json#/$defs/media_ice_configuration_request_body", body);
      return json(route, inksonWire("mock-ice-config", body));
    }

    if (
      /^\/_arkret\/self\/blobs\/[^/]+$/.test(url.pathname) &&
      route.request().method() === "GET"
    ) {
      const reference = decodeURIComponent(url.pathname.split("/").at(-1) ?? "");
      const encoded = reference ? demoNative.public_blobs?.[reference] : undefined;
      if (encoded) {
        return route.fulfill({ status: 200, contentType: "application/octet-stream", headers: { "cache-control": "private, no-store", "content-disposition": "attachment" }, body: Buffer.from(encoded, "base64url") });
      }
      if (reference !== DEMO_BLOB_REF) return mockProblem(route, "not_found", "Blob not found");
      return route.fulfill({ status: 200, contentType: "image/png", headers: { "cache-control": "private, no-store", "content-disposition": "inline" }, body: Buffer.from(DEMO_AVATAR_PNG_BASE64, "base64") });
    }

    // Preseeded policy projections have no underlying Authority authentication
    // session. Only the live Authority can issue a publication approval.
    if (url.pathname === "/_arkret/self/recovery-policy" && route.request().method() === "GET") {
      return json(route, { active_policy: recoveryPolicy });
    }
    if (url.pathname === "/_arkret/gate/account/recovery-policy-approvals" && route.request().method() === "POST") {
      validateMockSchema("schemas/recovery-policy.schema.json#/$defs/recovery_policy_approval_request_body", route.request().postDataJSON());
      return mockProblem(route, "unsupported", "This fixture does not issue Account Authority approvals.", "not_implemented");
    }

    if (options.preseedRecoveryMaterial === true && url.pathname === new URL(PRESEEDED_BACKUP_UNLOCK_FIXTURE.url).pathname) {
      const body = validateFixtureDpopRequest(route, PRESEEDED_BACKUP_UNLOCK_FIXTURE);
      validateMockSchema(PRESEEDED_BACKUP_UNLOCK_FIXTURE.requestSchema, body);
      if (!keyBackups.has(PRESEEDED_BACKUP_UNLOCK_FIXTURE.backupId)) throw new Error("mock backup unlock requires the explicitly preseeded backup");
      // A closed service-unavailable result is not an unlock challenge or proof.
      return mockProblem(route, "temporarily_unavailable", "The explicitly preseeded backup unlock service is temporarily unavailable in this fixture.");
    }

    if (
      /^\/_arkret\/self\/keys\/backups\/[^/]+\/unlock-challenges$/.test(url.pathname) &&
      route.request().method() === "POST"
    ) {
      // Backup summaries do not provide the native challenge or one-use ledger.
      // Keep that positive contract uncovered and expose its registered refusal.
      return mockProblem(route, "unsupported", "Native backup unlock challenges are not implemented by this fixture.", "not_implemented");
    }

    const keyBackupMatch = url.pathname.match(
      /^\/_arkret\/self\/keys\/backups\/([^/]+)$/,
    );
    if (keyBackupMatch) {
      if (route.request().method() === "PUT") {
        const body = ((await contractRequestBody(route)) ?? {}) as Record<
          string,
          unknown
        >;
        const ciphertext = body.ciphertext;
        if (typeof ciphertext !== "string" ||
            Buffer.from(ciphertext, "base64url").toString("base64url") !== ciphertext ||
            "backup_kind" in body || "ciphertext_digest" in body || "domain_separation" in body) {
          return mockProblem(route, "schema_violation", "Invalid key backup envelope");
        }
        const digest = "sha256:" + createHash("sha256").update(Buffer.from(ciphertext, "base64url")).digest("hex");
        const backupId = decodeURIComponent(keyBackupMatch[1]);
        const encryption = body.encryption as Record<string, unknown>;
        const summary: Record<string, unknown> = {
          backup_id: backupId, backup_kind: "secret_storage", ciphertext_digest: digest,
          encryption: {recipient_kind: encryption.recipient_kind, recipient_key_ref: encryption.recipient_key_ref},
        };
        for (const field of ["actor_id", "device_id", "backup_version", "series_id", "series_sequence",
                            "supersedes_id", "supersedes_digest", "expires_at", "created_at", "updated_at", "contents"]) {
          if (field in body) summary[field] = body[field];
        }
        keyBackups.set(backupId, summary);
        return json(route, { backup_id: backupId, status: "accepted", ciphertext_digest: digest });
      }
    }
    if (
      url.pathname === "/_arkret/self/keys/backups" &&
      route.request().method() === "GET"
    ) {
      const backupClass = url.searchParams.get("backup_kind");
      const seriesId = url.searchParams.get("series_id");
      if (backupClass && backupClass !== "secret_storage" && backupClass !== "content_epoch_root_deposit") {
        return mockProblem(route, "invalid_request", "unsupported backup kind", "query_invalid");
      }
      const backups = Array.from(keyBackups.values()).filter(
        (backup) =>
          (backupClass ? backup.backup_kind === backupClass : true) &&
          (seriesId ? backup.series_id === seriesId : true),
      );
      return json(route, {
        backups,
        active_series: {
          account_id: accountId,
          control_realm_id: PRINCIPAL_CONTROL_REALM,
          authority_commit_id: mockCommitId({ account_id: accountId, backup_kind: "secret_storage" }),
          // This fixture's accepted pointer is independent of object uploads,
          // deletions and the list filter; only preseeded recovery activates it.
          secret_storage: options.preseedRecoveryMaterial === true
            ? {
                state: "active",
                active_series_id: "ak:backup_series:019a6aa0-0000-7000-8000-000000000003",
                current_commit_id: mockCommitId({ account_id: accountId, backup_kind: "secret_storage" }),
                series_pointer_revision: "1",
                series_tail_mutation_revision: "0",
                retained_superseded_series_ids: [],
                superseded_retention_revision: "0",
              }
            : { state: "absent" },
        },
        has_more: false,
      });
    }

    if (
      /^\/_arkret\/open\/services\/[^/]+\/resolution$/.test(url.pathname) &&
      route.request().method() === "GET"
    ) {
      if (decodeURIComponent(url.pathname.split("/")[4]) === currentDirectoryServiceResolution.service_id) {
        return mockProblem(route, "not_found", "resource not found");
      }
      return json(route, inksonWire("service-resolution", {}));
    }

    if (url.pathname === new URL(ACTOR_PROFILE_UNAVAILABLE_FIXTURE.url).pathname) {
      // Only the ordinary bearer fixture receives the deployment-level refusal.
      // Signed callers must pass the live fixture's holder and membership checks.
      const request = route.request();
      if (request.headers().authorization === "Bearer sx:e2e-token") {
        expect(request.url()).toBe(ACTOR_PROFILE_UNAVAILABLE_FIXTURE.url);
        expect(request.method()).toBe("POST");
        expect(mockOperationForRequest(request.method(), new URL(request.url()).pathname).operation_id).toBe(ACTOR_PROFILE_UNAVAILABLE_FIXTURE.operation);
        validateMockSchema(ACTOR_PROFILE_UNAVAILABLE_FIXTURE.requestSchema, await contractRequestBody(route));
        return mockProblem(route, "unsupported", "Native Actor Profile resolution is not implemented by this fixture.", "not_implemented");
      }
      const body = validateFixtureDpopRequest(route, ACTOR_PROFILE_UNAVAILABLE_FIXTURE) as {
        realm_id: string; actor_ids: unknown[];
      };
      validateMockSchema(ACTOR_PROFILE_UNAVAILABLE_FIXTURE.requestSchema, body);
      const fixture = nativeFixtures.get(body.realm_id);
      // A display-only Direct summary is not native joined-membership evidence.
      if (!fixture || !nativeReadable(fixture) || body.realm_id === PRINCIPAL_CONTROL_REALM
          || !nativeSignerRecipientMatches(fixture, accountId)) {
        return mockProblem(route, "not_found", "Shared Collaboration Realm is not available to this fixture holder.");
      }
      // No live accepted Profile Event/Commit closure is authored by this mock.
      return json(route, {
        profiles: [],
        failures: body.actor_ids.map(actor_id => ({ actor_id, reason_code: "profile_unavailable" })),
      });
    }

    if (await remaining(route, url)) return;
    const operation = mockOperationForRequest(route.request().method(), url.pathname);
    throw new Error(`mock operation is not implemented: ${operation.operation_id}`);
  });
  return {
    demoRealm: DEMO_REALM,
    demoBoardSpace: DEMO_BOARD_SPACE,
    hasSeededCards: includeDemoRealms && !options.emptyBoard,
    demoStrands: {
      review: DEMO_STRAND_LEGAL_REVIEW, scope: DEMO_STRAND_ONBOARDING_COPY,
      security: DEMO_STRAND_SECURITY_SIGNOFF, secondary: DEMO_STRAND_SECONDARY_CARD,
      chatGeneral: demoNative.ids.chat_general, chatOperations: demoNative.ids.chat_operations,
      chatPlanning: demoNative.ids.chat_planning,
    },
    watchReads,
  };
}

async function contractRequestBody(route: Route) {
  const method = route.request().method().toUpperCase();
  if (method === "GET" || method === "HEAD") {
    return undefined;
  }
  const raw = route.request().postData();
  if (!raw) {
    return undefined;
  }
  try {
    return JSON.parse(raw);
  } catch {
    return raw;
  }
}

function directoryRealmResolution() {
  return {
    realm_id: DEMO_REALM,
    public_metadata: {
      display_name: "Arkret Demo Realm",
      summary: "Shared demo Realm served by mocked server",
    },
    indexed_at: "2026-06-13T00:00:00.000Z",
    expires_at: "2099-01-01T00:00:00.000Z",
  };
}

function directoryServiceDescribe() {
  return {
    service_id: currentDirectoryServiceResolution.service_id,
    service_resolution: {
      did: currentDirectoryDid,
      method_history_head: currentDirectoryServiceResolution.method_history_evidence.boundary.to_method_history_head,
      version_id: currentDirectoryServiceResolution.method_history_evidence.boundary.to_version_id,
    },
    trust_domain: "ak:trust_domain:server.local",
    service_kind: "directory_service",
    protocol_version: "1.0",
    supported_profiles: [],
    ...currentHttpDescribeCapabilities(
      [DIRECTORY_PUBLIC_READ_BUNDLE],
      "https://directory.example/",
    ),
    supported_features: [],
    authentication_metadata: {},
    limits: {},
    plaintext_visibility: {},
    rate_limit_policy: { policy_tag: "1", entries: [] },
    verified_profiles: [],
    interop_surfaces: [],
    development_only: false,
    resource_kinds: ["realm"],
  };
}

function principalServiceDescribe(baseUrl = "https://local.host/") {
  // The local HTTP listener is a proxy for the canonical HTTPS Station.
  // ServiceDescribe advertises the canonical binding, never the proxy ingress.
  const transport = new URL(baseUrl);
  if (transport.protocol === "http:" && transport.port === "8787" &&
    ["127.0.0.1", "localhost", "[::1]"].includes(transport.hostname)) {
    baseUrl = "https://local.host/";
  }
  return {
    service_id: CURRENT_STATION_ID,
    service_resolution: {
      did: CURRENT_STATION_DID,
      method_history_head: currentPrincipalServiceResolution.method_history_evidence.boundary.to_method_history_head,
      version_id: currentPrincipalServiceResolution.method_history_evidence.boundary.to_version_id,
    },
    trust_domain: "ak:trust_domain:server.local",
    service_kind: "station",
    protocol_version: "1.0",
    supported_profiles: [
      "ak.profile.minimal_client.v1",
      "ak.profile.chat_mvp.v1",
      "ak.profile.kanban_mvp.v1",
      "ak.profile.full_client.v1",
      "ak.profile.e2ee_client.v1",
      "ak.profile.push_gateway.v1",
      "ak.profile.mimi_interop.v1",
      "ak.profile.core_event_store.v1",
      "ak.profile.station_events_api.v1",
    ],
    supported_features: [],
    ...currentHttpDescribeCapabilities([
      PRINCIPAL_HTTP_CORE_BUNDLE,
    ], baseUrl),
    authentication_metadata: {
      account_authority: {
        origin: "https://auth.local.host",
        gate_account_base_url: "https://auth.local.host/_arkret/gate/account",
      },
      methods: [
        {
          method: "oidc",
          issuer_uri: "https://auth.local.host/",
          openid_configuration_url:
            "https://auth.local.host/.well-known/openid-configuration",
          client_id: "01GFWR28C4KNE04WG3HKXB7C9R",
          scopes: ["openid", "profile"],
          grant_exchange: { kind: "account_handoff" },
        },
      ],
    },
    limits: {},
    rate_limit_policy: {
      policy_tag: "1",
      entries: [
        {
          endpoint: "/_arkret",
          rate_limit_scope: "service",
          window_ms: 60_000,
          max_request_count: 120,
        },
      ],
    },
    plaintext_visibility: {
      max_visibility: "none",
      notes: "E2EE-only mock: no plaintext-visible service surface.",
    },
    verified_profiles: [],
    interop_surfaces: [],
    development_only: true,
  };
}

function eventsServiceDescribe() {
  return {
    ...principalServiceDescribe(),
    supported_profiles: ["ak.profile.core_event_store.v1"],
    supported_features: [],
  };
}

function staticMockResponseFixtures(): StaticMockResponseFixture[] {
  return [
    {
      operation_id: "ak.server.read.describe.v1",
      status: 200,
      value: principalServiceDescribe(),
    },
    {
      operation_id: "ak.server.read.describe.v1",
      status: 200,
      value: eventsServiceDescribe(),
    },
    {
      operation_id: "ak.open.mimi.provider_directory.resource.get.v1",
      status: 200,
      value: mimiProviderDirectory(),
    },
    {
      operation_id: "ak.find.directory.realm.read.resolve.v1",
      status: 200,
      value: directoryRealmResolution(),
    },
    {
      operation_id: "ak.find.directory.read.describe.v1",
      status: 200,
      value: directoryServiceDescribe(),
    },
  ];
}

function mimiProviderDirectory() {
  const features = [
    "key_material",
    "room_update",
    "notify",
    "submit_message",
    "consent",
    "identifier_query",
    "proxy_download",
  ].sort();
  return inksonWire("mock-mimi-directory", {
    schema: "ak.schema.mimi_interop.v1",
    service_id: CURRENT_STATION_ID,
    service_kind: "mimi_provider_facade",
    supported_profiles: ["ak.profile.mimi_interop.v1"],
    mimi: {
      protocol_draft: "draft-ietf-mimi-protocol-06",
      content_draft: "draft-ietf-mimi-content-08",
      room_policy_draft: "draft-ietf-mimi-room-policy-03",
      identifier_draft: "draft-kohbrok-mimi-identifiers-01",
      base_url: "https://local.host/_arkret/open/mimi",
      provider_id: "mimi://mimi.example.com",
      endpoints: features.map((endpointId) => ({
        endpoint_kind: endpointId,
        relative_path: `/_arkret/open/mimi/${endpointId.replaceAll("_", "-")}`,
      })),
      features,
      mls_cipher_suites: ["MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519"],
      content_profiles: ["application/mimi-content"],
      room_policy_components: ["membership"],
    },
  });
}

function snapshotUnavailable(route: Route) {
  return json(route, {
    ...mockProblemFields(snapshotUnavailableDescriptor),
    detail: "The requested snapshot is not available in this fixture.",
  }, snapshotUnavailableDescriptor.http_status, "application/problem+json");
}

export function buildMockProblem(code: string, detail: string, reasonCode?: string) {
  const descriptor = reasonCode === undefined ? activeMockErrorDescriptor(code) : reasonDescriptor(reasonCode);
  if (descriptor.code !== code) throw new Error("mock reason_code does not match the registered Problem");
  return { ...mockProblemFields(descriptor), detail };
}

function mockProblem(route: Route, code: string, detail: string, reasonCode?: string) {
  const body = buildMockProblem(code, detail, reasonCode);
  return json(route, body, body.status, "application/problem+json");
}

function json(route: Route, body: unknown, status = 200, contentType = "application/json", headers?: Record<string, string>) {
  if (new URL(route.request().url()).pathname.startsWith("/_arkret/") && status >= 400) {
    validateRegisteredMockProblem(status, body, contentType);
  }
  validateMockResponse(route, status, body, contentType);
  return route.fulfill({
    status,
    contentType,
    body: JSON.stringify(body),
    ...(headers ? { headers } : {}),
  });
}
