import { agentBirthProbe } from "./agentBirthProbe";
import { expect, test } from "@playwright/test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { CURRENT_ACCOUNT_ID, DEMO_REALM, PRINCIPAL_CONTROL_REALM, inksonWire, mockArkretApi, validateMockResponseForOperation, validateMockSchema } from "../e2e/mockArkretApi";
import { captureRouteHandler, driveOnce, mockOperations } from "./mockShapeDriver";

type Fixture = {
  snapshot: Record<string, any>;
  committed_events: Array<{ event: Record<string, any>; commit: Record<string, any> }>;
  signer_facts: Array<Record<string, any>>;
  source_authorization: { event: Record<string, any>; commit: Record<string, any> };
  source_create: { event: Record<string, any>; commit: Record<string, any> };
  identity: { did: string; account_id: { principal_id: string; station_id: string }; principal_control_realm_id: string; inception_log_entry: Record<string, any>; resolution: Record<string, any> };
  account_entry: Record<string, any>;
  ids: Record<string, string>;
  public_blobs?: Record<string, string>;
  managed_agent: Record<string, any>;
};

const build = () => inksonWire<Fixture>("mock-realm-fixture", {
  salt: 9, title: "Contract Realm", board: true,
});
const verify = (fixture: Fixture) => inksonWire("mock-realm-verify", fixture);

function declaredPlaintextServices(fixture: Fixture) {
  return {
    services: [{
      service_id: fixture.identity.account_id.station_id,
      service_kind: "station",
      purposes: ["realm search"],
      data_classes: ["full_text_index"],
      visibility: "derived_plaintext",
    }],
  };
}

test("Plaintext-visible service bootstrap retains the signed declaration and exact current source", () => {
  const original = build();
  for (const payload of [{ services: [] }, declaredPlaintextServices(original)]) {
    const fixture = inksonWire<Fixture>("mock-realm-fixture", {
      salt: 9, title: "Declared service Realm", plaintext_visible_services: payload.services,
    });
    expect(verify(fixture)).toEqual({ verified: true });
    const index = fixture.committed_events.findIndex(full => full.event.kind === "ak.realm.settings.update");
    expect(index).toBeGreaterThan(0);
    const full = fixture.committed_events[index];
    const creatorJoin = fixture.committed_events.findIndex(({ event }) => event.kind === "ak.member.state");
    expect(index).toBeLessThan(creatorJoin);
    expect(full.event.payload.expected_commit_id).toBeNull();
    expect(full.event.payload.settings.plaintext_visible_services).toEqual(payload.services);
    expect(full.commit.event_id).toBe(full.event.event_id);
    expect(full.commit.previous_commit_id).toBe(fixture.committed_events[index - 1].commit.commit_id);
    expect(full.event.producer_proof.signature).toMatch(/^[A-Za-z0-9_-]{86}$/);
    const row = fixture.snapshot.page.entries.find((row: any) => row.selector.kind === "realm_settings");
    expect(row).toEqual({
      selector: { kind: "realm_settings" },
      revision: { commit_id: full.commit.commit_id, stream_position: full.commit.stream_position },
      value: full.event.payload.settings,
    });
    expect(fixture.account_entry.current.entries).toContainEqual(row);
    validateMockSchema("schemas/current-state.schema.json", row);
  }
});

test("Plaintext-visible service fixtures reject invalid declarations and signed/current tampering", () => {
  const original = build();
  const declaration = declaredPlaintextServices(original);
  for (const payload of [
    [{ ...declaration.services[0], undeclared_field: true }],
    [{ ...declaration.services[0], data_classes: ["unregistered_plaintext_class"] }],
  ]) {
    expect(() => inksonWire("mock-realm-fixture", {
      salt: 9, title: "Invalid declaration", plaintext_visible_services: payload,
    })).toThrow();
  }
  const fixture = inksonWire<Fixture>("mock-realm-fixture", {
    salt: 9, title: "Declaration negatives", plaintext_visible_services: declaration.services,
  });
  for (const mutation of ["service", "signature", "current value", "current source", "current revision", "unknown kind"] as const) {
    const changed = structuredClone(fixture);
    const full = changed.committed_events.find(full => full.event.kind === "ak.realm.settings.update")!;
    const row = changed.snapshot.page.entries.find((row: any) => row.selector.kind === "realm_settings");
    if (mutation === "service") full.event.payload.settings.plaintext_visible_services[0].service_id = "ak:did_core:web:unapproved.example";
    if (mutation === "signature") {
      full.event.producer_proof.signature = changedSignature(full.event.producer_proof.signature);
    }
    if (mutation === "current value") row.value.plaintext_visible_services = [];
    if (mutation === "current source") row.source_stream_ref = { kind: "realm", realm_id: original.identity.principal_control_realm_id };
    if (mutation === "current revision") row.revision = { commit_id: changed.committed_events[0].commit.commit_id, stream_position: 0 };
    if (mutation === "unknown kind") full.event.kind = "ak.realm.unregistered_fixture_kind";
    expect(() => verify(changed), mutation).toThrow();
  }
});
const scanRequest = (fixture: Fixture) => ({
  stream_ref: fixture.committed_events[0].commit.stream_ref,
  after_position: null,
  limit: 100,
});
const scan = (fixture: Fixture, request = scanRequest(fixture)) =>
  inksonWire<Record<string, any>>("mock-realm-scan", { fixture, request });
const currentCommittedCursor = (fixture: Fixture) => {
  const { digest } = inksonWire<{ digest: string }>("sha256-canonical-json", { value: {
    account_id: fixture.identity.account_id, device_id: fixture.signer_facts[1].device_id,
    stream_refs: [fixture.committed_events[0].commit.stream_ref], actor_ids: [],
    cuts: [{ realm_id: fixture.snapshot.manifest.realm_id, snapshot_id: fixture.snapshot.manifest.snapshot_id }],
  } });
  return `ak:cursor:e2e-events-${digest.replace(/^sha256:/, "")}`;
};
const changedSignature = (signature: string) =>
  `${signature[0] === "A" ? "B" : "A"}${signature.slice(1)}`;

function decodeStreamFrames(body: unknown): Array<Record<string, any>> {
  // driveOnce parses a single JSON frame, but retains multi-frame NDJSON.
  const frames: unknown[] = typeof body === "string"
    ? body.trim().split("\n").filter(line => line.trim()).map(line => JSON.parse(line))
    : [body];
  if (frames.length === 0 || frames.some(frame =>
    frame === null || typeof frame !== "object" || Array.isArray(frame))) {
    throw new Error("Expected stream frames as JSON objects or NDJSON objects");
  }
  return frames as Array<Record<string, any>>;
}

function signerRequest(fixture: Fixture) {
  const fact = fixture.signer_facts[1];
  const full = fixture.committed_events.find(({ event }) => event.event_id === fact.event_id)!;
  return {
    request_id: "ak:request:01904100-0000-7000-8000-000000000001",
    stream_ref: full.commit.stream_ref,
    queries: [{
      verification_mode: "historical_event", sender_kind: "account_device",
      actor: fact.actor, device_id: fact.device_id, verification_method: fact.verification_method,
      committed_event_ref: {
        event_id: full.event.event_id, commit_id: full.commit.commit_id,
        stream_position: full.commit.stream_position,
      },
    }],
  };
}

test("Native Realm fixture verifies WebVH inception and scans original committed Events at the snapshot cut", () => {
  const fixture = build();
  expect(fixture.identity.did).toMatch(/^did:webvh:/);
  expect(verify(fixture)).toEqual({ verified: true });
  const outcome = scan(fixture);
  expect(outcome.committed_events).toEqual(fixture.committed_events);
  expect(outcome.truncated).toBe(false);
  expect(outcome.readable_floor).toMatchObject({
    oldest_position: 0, floor_commit_id: fixture.committed_events[0].commit.commit_id,
    floor_reason_code: "stream_start",
  });
  const last = fixture.committed_events.at(-1)!;
  expect(fixture.snapshot.manifest.visible_stream_heads).toEqual([{
    stream_ref: last.commit.stream_ref, stream_position: last.commit.stream_position,
    commit_id: last.commit.commit_id,
  }]);
});

test("Encrypted native Realm has authenticated public MLS material and exact Genesis current", () => {
  const fixture = inksonWire<Fixture>("mock-realm-fixture", {
    salt: 9, title: "Encrypted Contract Realm", board: true, encrypted: true,
  });
  expect(verify(fixture)).toEqual({ verified: true });
  const genesis = fixture.committed_events.filter(full => full.event.kind === "ak.mls.genesis");
  expect(genesis).toHaveLength(1);
  const full = genesis[0];
  const payload = full.event.payload;
  for (const reference of [payload.group_info_ref, payload.ratchet_tree_ref]) {
    const encoded = fixture.public_blobs?.[reference];
    expect(typeof encoded).toBe("string");
    const bytes = Buffer.from(encoded!, "base64url");
    expect(bytes.length).toBeGreaterThan(0);
    expect(reference).toBe(`ak:blob:${Buffer.concat([Buffer.from([0x01]), createHash("sha256").update(bytes).digest()]).toString("base64url")}`);
  }
  expect(payload.creator_leaf_authority.authorization_event_id).toBe(fixture.source_authorization.event.event_id);
  expect(payload.creator_leaf_authority.endpoint).toEqual({
    kind: "device", device_id: fixture.source_authorization.event.payload.device_id,
  });
  const fact = fixture.signer_facts.find(fact => fact.event_id === full.event.event_id)!;
  expect(payload.creator_leaf_authority.leaf_signature_key_base64url).toBe(fact.key.public_key_base64url);
  const rows = fixture.snapshot.page.entries.filter((row: any) => row.selector.kind === "mls_group");
  expect(rows).toHaveLength(1);
  expect(rows[0]).not.toHaveProperty("source_stream_ref");
  expect(full.commit.stream_ref).toEqual({ kind: "realm", realm_id: fixture.snapshot.manifest.realm_id });
  expect(rows[0].revision).toEqual({ commit_id: full.commit.commit_id, stream_position: full.commit.stream_position });
  expect(rows[0].value).toMatchObject({
    genesis_event_id: full.event.event_id, current_mls_commit_event_id: full.event.event_id,
    epoch: "0", public_tree_ref: payload.ratchet_tree_ref,
  });
  expect(scan(fixture).committed_events).toEqual(fixture.committed_events);
});

test("Encrypted native Realm rejects altered public MLS bytes and Genesis authority/current bindings", () => {
  const fixture = inksonWire<Fixture>("mock-realm-fixture", {
    salt: 9, title: "Encrypted Contract Negatives", board: true, encrypted: true,
  });
  const genesisIndex = fixture.committed_events.findIndex(full => full.event.kind === "ak.mls.genesis");
  expect(genesisIndex).toBeGreaterThanOrEqual(0);
  for (const mutation of ["group info bytes", "tree bytes", "missing tree", "creator authorization", "creator device", "creator leaf", "current epoch", "current source", "current public tree"] as const) {
    const changed = structuredClone(fixture);
    const payload = changed.committed_events[genesisIndex].event.payload;
    if (mutation === "group info bytes" || mutation === "tree bytes") {
      const reference = mutation === "group info bytes" ? payload.group_info_ref : payload.ratchet_tree_ref;
      const bytes = Buffer.from(changed.public_blobs![reference], "base64url");
      bytes[0] ^= 1;
      changed.public_blobs![reference] = bytes.toString("base64url");
    }
    if (mutation === "missing tree") delete changed.public_blobs![payload.ratchet_tree_ref];
    if (mutation === "creator authorization") payload.creator_leaf_authority.authorization_event_id = fixture.committed_events[0].event.event_id;
    if (mutation === "creator device") payload.creator_leaf_authority.endpoint.device_id = "ak:device:01964137-0000-7000-8000-0000000000a2";
    if (mutation === "creator leaf") payload.creator_leaf_authority.leaf_signature_key_base64url = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";
    const current = changed.snapshot.page.entries.find((row: any) => row.selector.kind === "mls_group");
    if (mutation === "current epoch") current.value.epoch += 1;
    if (mutation === "current source") {
      const other = fixture.snapshot.page.entries.find((row: any) => row.revision.commit_id !== current.revision.commit_id);
      current.revision = structuredClone(other.revision);
    }
    if (mutation === "current public tree") current.value.public_tree_ref = payload.group_info_ref;
    expect(() => verify(changed), mutation).toThrow();
  }
  expect(verify(fixture)).toEqual({ verified: true });
});

for (const claim of ["slug", "PCR", "Agent"] as const) {
  test("Managed Agent competing claims on " + claim, async () => {
    const { page, handler } = captureRouteHandler();
    await mockArkretApi(page as never, { seedDefaultActiveAgent: false });
    const agent = build().managed_agent;
    const left = agentBirthProbe(agent, "assistant");
    const right = claim === "slug"
      ? agentBirthProbe(agent, "assistant", 43)
      : agentBirthProbe(agent, "other", claim === "PCR" ? undefined : 41);
    const first = left.provision_event.event.payload;
    const second = right.provision_event.event.payload;
    expect(first.agent_id === second.agent_id).toBe(claim !== "slug");
    expect(first.agent_slug === second.agent_slug).toBe(claim === "slug");
    expect(first.principal_control_realm_id === second.principal_control_realm_id).toBe(claim === "PCR");

    const url = "https://local.host/_arkret/self/agents";
    const send = (postData: typeof left, key: string) => driveOnce(handler(), {
      url, method: "POST", postData,
      headers: { authorization: "Bearer sx:e2e-token", "idempotency-key": key },
    });
    const [a, b] = await Promise.all([send(left, "left"), send(right, "right")]);
    expect([a?.status, b?.status].sort()).toEqual([200, 409]);
    const [winner, loser, key, accepted, rejected] = a?.status === 200
      ? [first, right, "right", a, b] as const
      : [second, left, "left", b, a] as const;
    expect(accepted?.body).toMatchObject({
      agent_account_id: { principal_id: winner.agent_id },
      principal_control_realm_id: winner.principal_control_realm_id,
    });
    const reason = claim === "PCR" ? "agent_pcr_genesis_declaration_conflict"
      : claim === "Agent" ? "agent_provisioning_already_declared" : undefined;
    for (const response of [rejected, await send(loser, key)]) {
      expect(response?.status).toBe(409);
      expect((response?.body as any).type).toContain(reason ? "failed_precondition" : "duplicate_conflict");
      expect((response?.body as any).reason_code).toBe(reason);
    }
    const listed = await driveOnce(handler(), { url, method: "GET" });
    const contenders = (listed?.body as any).agents.filter((row: any) =>
      [first.agent_id, second.agent_id].includes(row.agent_id));
    expect(contenders).toMatchObject([{ agent_id: winner.agent_id, slug: winner.agent_slug }]);
  });
}

test("Managed Agent keeps seeded PCR claims but releases a deactivated Agent's slug", async () => {
  const { page, handler } = captureRouteHandler();
  await mockArkretApi(page as never);
  const agent = build().managed_agent;
  const url = "https://local.host/_arkret/self/agents";
  const send = (slug: string, seed?: number) => driveOnce(handler(), {
    url, method: "POST", postData: agentBirthProbe(agent, slug, seed),
    headers: { authorization: "Bearer sx:e2e-token", "idempotency-key": "reuse-" + slug },
  });
  const claimed = await send("other");
  expect(claimed?.status).toBe(409);
  expect(claimed?.body).toMatchObject({ reason_code: "agent_pcr_genesis_declaration_conflict" });
  const reused = await send("deactivated", 43);
  expect(reused?.status).toBe(200);
  const listed = await driveOnce(handler(), { url, method: "GET" });
  const sameSlug = (listed?.body as any).agents.filter((row: any) => row.slug === "deactivated");
  expect(sameSlug).toHaveLength(2);
  expect(sameSlug).toEqual(expect.arrayContaining([
    expect.objectContaining({ lifecycle: "deactivated" }),
    expect.objectContaining({ lifecycle: "active", agent_id: (reused?.body as any).agent_id }),
  ]));
});

test("Managed Agent birth commits both originals once, including after lost completion", async () => {
  const { page, handler } = captureRouteHandler();
  await mockArkretApi(page as never, { seedDefaultActiveAgent: false });
  const agent = build().managed_agent;
  const body = {
    did: agent.did,
    slug: agent.provision.event.payload.agent_slug,
    requested_scope: agent.requested_scope,
    provision_event: { event: agent.provision.event },
    genesis_event: { event: agent.genesis.event },
  };
  const url = "https://local.host/_arkret/self/agents";
  const send = (postData: typeof body, key: string) => driveOnce(handler(), {
    url, method: "POST", postData,
    headers: { authorization: "Bearer sx:e2e-token", "idempotency-key": key },
  });
  const agents = async () => {
    const result = await driveOnce(handler(), { url, method: "GET" });
    return (result?.body as any).agents.filter((row: any) => row.agent_id === agent.account_id.principal_id);
  };
  const mixed = await driveOnce(handler(), {
    method: "POST", url: "https://local.host/_arkret/self/events",
    postData: { events: [body.provision_event, body.genesis_event] },
  });
  expect(mixed?.status).toBe(422);
  expect((mixed?.body as any).type).toContain("schema_violation");
  expect(await agents()).toHaveLength(0);
  const overdeclared = { ...body, principal_control_realm_id: agent.principal_control_realm_id };
  expect((await send(overdeclared, "old-birth-fields"))?.status).toBe(422);
  expect(await agents()).toHaveLength(0);
  const altered = structuredClone(body);
  const proof = altered.genesis_event.event.producer_proof;
  proof.signature = changedSignature(proof.signature);
  expect((await send(altered, "invalid-genesis"))?.status).toBe(401);
  expect(await agents()).toHaveLength(0);
  const [left, right] = await Promise.all([send(body, "attempt-a"), send(body, "attempt-b")]);
  expect([left?.status, right?.status].sort()).toEqual([200, 409]);
  const [accepted, key] = left?.status === 200 ? [left, "attempt-a"] as const : [right, "attempt-b"] as const;
  const replay = await send(body, key);
  expect(replay?.status).toBe(200);
  expect(replay?.body).toEqual(accepted?.body);
  expect(replay?.body).toMatchObject({
    agent_account_id: agent.account_id, principal_control_realm_id: agent.principal_control_realm_id,
  });
  const conflict = await send(altered, key);
  expect(conflict?.status).toBe(409);
  expect((conflict?.body as any).type).toContain("duplicate_conflict");
  expect(await agents()).toHaveLength(1);

  const lost = captureRouteHandler();
  await mockArkretApi(lost.page as never, { seedDefaultActiveAgent: false });
  const attempt = {
    url, method: "POST", postData: body,
    headers: { authorization: "Bearer sx:e2e-token", "idempotency-key": "lost-first-receipt" },
  };
  await expect(driveOnce(lost.handler(), {
    ...attempt, onFulfill: () => { throw new Error("completion lost"); },
  })).rejects.toThrow("completion lost");
  const visible = await driveOnce(lost.handler(), { url, method: "GET" });
  expect((visible?.body as any).agents.filter((row: any) =>
    row.agent_id === agent.account_id.principal_id)).toHaveLength(1);
  const recovered = await driveOnce(lost.handler(), attempt);
  expect(recovered?.status).toBe(200);
  expect(recovered?.body).toEqual(accepted?.body);
});

test("Managed Agent native fixture retains its real source chain and full Account membership", () => {
  const fixture = build();
  expect(verify(fixture)).toEqual({ verified: true });
  const agent = fixture.managed_agent;
  expect(agent.did).toMatch(/^did:key:/);
  expect(agent.genesis.event.payload.birth_anchor_assertion.signature_algorithm).toBe("Ed25519");
  const birthDigest = agent.genesis.event.payload.birth_anchor_assertion.requested_scope_digest;
  expect(birthDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
  expect(birthDigest).toBe(agent.provision.event.payload.requested_scope_digest);
  const provision = {
    did: agent.did,
    slug: agent.provision.event.payload.agent_slug, requested_scope: agent.requested_scope,
    provision_event: { event: agent.provision.event }, genesis_event: { event: agent.genesis.event },
  };
  expect(inksonWire("mock-agent-provision-verify", provision)).toEqual({
    controller_account_id: fixture.identity.account_id,
    principal_control_realm_id: agent.principal_control_realm_id,
  });
  for (const value of [undefined, "sha256:" + "0".repeat(64)]) {
    const changed = structuredClone(provision);
    const assertion = changed.genesis_event.event.payload.birth_anchor_assertion;
    if (value === undefined) delete assertion.requested_scope_digest;
    else assertion.requested_scope_digest = value;
    expect(() => inksonWire("mock-agent-provision-verify", changed)).toThrow();
  }
  for (const invalid of [
    { ...provision, phase: "prepare" },
    { ...provision, agent_id: agent.account_id.principal_id },
    { ...provision, principal_control_realm_id: agent.principal_control_realm_id },
    { ...provision, genesis_event: provision.provision_event },
    { ...provision, provision_event: provision.genesis_event },
    { ...provision, requested_scope: { ...provision.requested_scope, actions: [] } },
  ]) expect(() => inksonWire("mock-agent-provision-verify", invalid)).toThrow();
  expect(agent.account_id.station_id).toBe(fixture.identity.account_id.station_id);
  expect(agent.account_id.principal_id).not.toBe(fixture.identity.account_id.principal_id);
  // Root RealmCreate omits realm_id on the wire to avoid a content-ID cycle.
  expect(agent.genesis.commit.stream_ref.realm_id).toBe(agent.principal_control_realm_id);
  expect(agent.genesis.event.event_id.replace(/^ak:event:/, "ak:realm:")).toBe(agent.principal_control_realm_id);
  expect(agent.genesis.commit.event_id).toBe(agent.genesis.event.event_id);
  expect(agent.runtime_authorization.event.scope_ref.realm_id).toBe(agent.principal_control_realm_id);
  expect(agent.runtime_authorization.commit.previous_commit_id).toBe(agent.genesis.commit.commit_id);
  const actor = { kind: "account", account_id: agent.account_id };
  expect(agent.runtime_authorization.event.actor_id).toEqual(actor);
  expect(agent.runtime_authorization.event.executed_by).toEqual({ kind: "account", account_id: fixture.identity.account_id });
  expect(agent.runtime_authorization.event.authorization_ref).toBe(agent.genesis.event.event_id);
  const joined = fixture.committed_events.find(full => full.event.kind === "ak.member.state"
    && full.event.payload.member_actor_id?.account_id?.principal_id === agent.account_id.principal_id)!;
  expect(joined).toBeDefined();
  expect(joined.event.payload.member_actor_id).toEqual(actor);
  expect(joined.event.payload.agent_controller_binding.controller_account_id).toEqual(fixture.identity.account_id);
  const controllerJoin = fixture.committed_events.find(full => full.event.event_id ===
    joined.event.payload.agent_controller_binding.controller_membership_generation_event_id)!;
  expect(controllerJoin.event.payload.member_actor_id).toEqual({ kind: "account", account_id: fixture.identity.account_id });
  const current = fixture.snapshot.page.entries.find((row: any) => row.selector.kind === "member_state"
    && row.selector.actor_id?.account_id?.principal_id === agent.account_id.principal_id);
  expect(current).toBeDefined();
  expect(current.selector.actor_id).toEqual(actor);
  expect(current.value.membership).toBe("join");
  expect(current).not.toHaveProperty("source_stream_ref");
  expect(joined.commit.stream_ref).toEqual({ kind: "realm", realm_id: fixture.snapshot.manifest.realm_id });
  expect(current.revision).toEqual({ commit_id: joined.commit.commit_id, stream_position: joined.commit.stream_position });
  expect(scan(fixture).committed_events).toEqual(fixture.committed_events);
});

test("Managed Agent native verification rejects altered delegation, possession and member source evidence", () => {
  const fixture = build();
  for (const mutation of ["resolution", "birth signature", "delegation", "possession signature", "source commit", "runtime commit", "member Account", "member source", "controller generation"] as const) {
    const changed = structuredClone(fixture);
    const agent = changed.managed_agent;
    if (mutation === "resolution") agent.genesis.event.payload.object.initial_resolution.version_id = "forged";
    if (mutation === "birth signature") agent.genesis.event.payload.birth_anchor_assertion.signature = changedSignature(agent.genesis.event.payload.birth_anchor_assertion.signature);
    if (mutation === "delegation") agent.runtime_authorization.event.authorization_ref = `${agent.did}#other-controller`;
    if (mutation === "possession signature") agent.runtime_claim.proof_of_possession.signature = changedSignature(agent.runtime_claim.proof_of_possession.signature);
    if (mutation === "source commit") agent.provision.commit.event_id = fixture.committed_events[0].event.event_id;
    if (mutation === "runtime commit") agent.runtime_authorization.commit.signature.signature = changedSignature(agent.runtime_authorization.commit.signature.signature);
    const current = changed.snapshot.page.entries.find((row: any) => row.selector.kind === "member_state"
      && row.selector.actor_id?.account_id?.principal_id === agent.account_id.principal_id);
    if (mutation === "member Account") current.selector.actor_id.account_id.station_id = fixture.identity.account_id.principal_id;
    if (mutation === "member source") {
      const other = fixture.snapshot.page.entries.find((row: any) => row.revision.commit_id !== current.revision.commit_id);
      current.revision = structuredClone(other.revision);
    }
    if (mutation === "controller generation") {
      const joined = changed.committed_events.find(full => full.event.kind === "ak.member.state"
        && full.event.payload.member_actor_id?.account_id?.principal_id === agent.account_id.principal_id)!;
      joined.event.payload.agent_controller_binding.controller_membership_generation_event_id = fixture.committed_events[0].event.event_id;
    }
    expect(() => verify(changed), mutation).toThrow();
  }
  expect(verify(fixture)).toEqual({ verified: true });
});

test("Historical signer query resolves only the exact accepted Event and Commit", () => {
  const fixture = build();
  const request = signerRequest(fixture);
  const outcome = inksonWire<Record<string, any>>("mock-realm-signer-keys", { fixture, request });
  expect(outcome).toMatchObject({
    request_id: request.request_id, stream_ref: request.stream_ref,
    endpoint_auth_bundles: [fixture.identity.endpoint_auth_bundle],
    resolutions: [{ status: "resolved", principal_kind: "account",
      endpoint_bundle_ref: fixture.identity.endpoint_auth_bundle.endpoint_bundle_ref,
      key: fixture.signer_facts[1].key, accepted_at: fixture.signer_facts[1].accepted_at }],
  });
  expect(outcome).not.toHaveProperty("recipient_account_id");
  expect(outcome.resolutions[0]).not.toHaveProperty("selector");
  const cached = inksonWire<Record<string, any>>("mock-realm-signer-keys", {
    fixture, request: { ...request, known_endpoint_bundle_refs: [fixture.identity.endpoint_auth_bundle.endpoint_bundle_ref] },
  });
  expect(cached.resolutions).toEqual(outcome.resolutions);
  expect(cached).not.toHaveProperty("endpoint_auth_bundles");
  const changed = structuredClone(request);
  changed.queries[0].committed_event_ref.commit_id = fixture.committed_events[0].commit.commit_id;
  expect(inksonWire<Record<string, any>>("mock-realm-signer-keys", {
    fixture, request: changed,
  }).resolutions).toEqual([{ status: "unavailable" }]);
});

test("Native read entry rejects changed signatures, source authorization and historical key facts", () => {
  const fixture = build();
  for (const mutation of ["snapshot signature", "commit signature", "producer signature", "source authorization", "historical key", "inception"] as const) {
    const changed = structuredClone(fixture);
    if (mutation === "snapshot signature") changed.snapshot.manifest.signature.signature = changedSignature(changed.snapshot.manifest.signature.signature);
    if (mutation === "commit signature") changed.committed_events[1].commit.signature.signature = changedSignature(changed.committed_events[1].commit.signature.signature);
    if (mutation === "producer signature") {
      const proof = changed.committed_events[1].event.producer_proof;
      proof.signature = changedSignature(proof.signature);
    }
    if (mutation === "source authorization") changed.source_authorization.commit.event_id = fixture.committed_events[0].event.event_id;
    if (mutation === "historical key") changed.signer_facts[1].key.public_key_base64url = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";
    if (mutation === "inception") changed.identity.inception_log_entry.versionId = "1-forged";
    expect(() => scan(changed), mutation).toThrow();
  }
  expect(verify(fixture)).toEqual({ verified: true });
});

test("Native fixture rejects forged producer Events, current rows and stream continuity", () => {
  const fixture = build();
  for (const mutation of ["original Event", "current value", "current revision", "predecessor"] as const) {
    const changed = structuredClone(fixture);
    if (mutation === "original Event") changed.committed_events[1].event.created_at = "2026-09-19T00:00:01.000Z";
    if (mutation === "current value") changed.snapshot.page.entries[0].value = { title: "Unsigned replacement" };
    if (mutation === "current revision") changed.snapshot.page.entries[0].revision.stream_position += 1;
    if (mutation === "predecessor") changed.committed_events[1].commit.previous_commit_id = null;
    expect(() => verify(changed), mutation).toThrow();
  }
  expect(scan(fixture).committed_events).toEqual(fixture.committed_events);
});

test("Native scan and historical signer query reject a different Realm or recipient Account", () => {
  const fixture = build();
  const other = inksonWire<Fixture>("mock-realm-fixture", { salt: 10, title: "Other Realm" });
  expect(() => scan(fixture, { ...scanRequest(fixture), stream_ref: other.committed_events[0].commit.stream_ref })).toThrow();
  const request = signerRequest(fixture);
  const wrongRecipient = { ...request, recipient_account_id: fixture.identity.account_id };
  expect(() => inksonWire("mock-realm-signer-keys", { fixture, request: wrongRecipient })).toThrow();
  const wrongRealm = { ...request, stream_ref: other.committed_events[0].commit.stream_ref };
  expect(() => inksonWire("mock-realm-signer-keys", { fixture, request: wrongRealm })).toThrow();
});

async function mockReadFixture() {
  const captured = captureRouteHandler();
  await mockArkretApi(captured.page as never);
  const fixture = inksonWire<Fixture>("mock-realm-fixture", {
    salt: 9, title: "Arkret Demo Realm", board: true,
  });
  return { fixture, route: captured.handler() };
}

test("Self Watch current reads the SDK-verified complete cell without advancing its cut", async () => {
  const fixture = build();
  const original = structuredClone(fixture);
  const request = {
    stream_ref: {kind: "realm", realm_id: fixture.snapshot.manifest.realm_id}, selector: { kind: "strand_watch", strand_id: fixture.ids.review,
    watcher_actor_id: { kind: "account", account_id: fixture.identity.account_id } },
  };
  const current = inksonWire<Record<string, any>>("mock-exact-current", { fixture, request });
  expect(current).toEqual({
    status: "never_written",
    governance_generation: fixture.snapshot.manifest.governance_generation,
    effective_stream_head: fixture.snapshot.manifest.visible_stream_heads[0],
    selector: { kind: "strand_watch", strand_id: request.selector.strand_id, watcher_actor_id: request.selector.watcher_actor_id },
  });
  validateMockSchema("schemas/exact-current-state-read.schema.json#/$defs/exact_current_state_read_response_body", current);
  expect(fixture).toEqual(original);
  for (const field of ["Realm", "Strand", "Account", "Station"] as const) {
    const changed = structuredClone(request);
    if (field === "Realm") changed.stream_ref.realm_id = inksonWire<Fixture>("mock-realm-fixture", { salt: 10, title: "Other" }).snapshot.manifest.realm_id;
    if (field === "Strand") changed.selector.strand_id = "ak:strand:AWXzIPVUImfYgHnXgbHa3_vgjelzSn9R639KPlpGif5c";
    if (field === "Account") changed.selector.watcher_actor_id.account_id.principal_id = "ak:did_core:web:other.example";
    if (field === "Station") changed.selector.watcher_actor_id.account_id.station_id = "ak:did_core:web:other.example";
    expect(() => inksonWire("mock-exact-current", { fixture, request: changed }), field).toThrow();
  }
  const changed = structuredClone(fixture);
  changed.snapshot.page.entries.push({
    selector: current.selector,
    revision: { commit_id: current.effective_stream_head.commit_id, stream_position: current.effective_stream_head.stream_position },
    value: { level: "muted" },
  });
  expect(() => inksonWire("mock-exact-current", { fixture: changed, request })).toThrow();
});

test("Watch read controls delay only the exact response and keep failures and other targets independent", async () => {
  const captured = captureRouteHandler();
  const scenario = await mockArkretApi(captured.page as never);
  const fixture = inksonWire<Fixture>("mock-realm-fixture", { salt: 9, title: "Arkret Demo Realm", board: true });
  const target = { realmId: scenario.demoRealm, strandId: scenario.demoStrands.review };
  const request = {
    stream_ref: {kind: "realm", realm_id: target.realmId}, selector: {kind: "strand_watch", strand_id: target.strandId,
    watcher_actor_id: { kind: "account", account_id: fixture.identity.account_id } },
  };
  const current = inksonWire("mock-exact-current", { fixture, request });
  const route = captured.handler();
  const url = "https://local.host/_arkret/self/current-state/exact";
  const gate = scenario.watchReads.holdNext(target);
  let entered = false;
  void gate.entered.then(() => { entered = true; });
  let delivered = false;
  let pending: ReturnType<typeof driveOnce> | undefined;
  let timeout: ReturnType<typeof setTimeout> | undefined;
  try {
    for (const field of ["principal_id", "station_id"] as const) {
      const foreign = structuredClone(request);
      foreign.selector.watcher_actor_id.account_id[field] = "ak:did_core:web:other.example";
      const refused = await Promise.race([
        driveOnce(route, { url, method: "POST", postData: foreign }),
        new Promise<never>((_, reject) => {
          timeout = setTimeout(() => reject(new Error("foreign Actor consumed the own watch gate")), 5_000);
        }),
      ]);
      clearTimeout(timeout);
      timeout = undefined;
      expect(refused?.status).toBe(404);
      expect(refused?.body).not.toHaveProperty("result");
      expect(scenario.watchReads.count(target)).toBe(0);
      expect(entered).toBe(false);
    }
    pending = driveOnce(route, { url, method: "POST", postData: request }).then(result => { delivered = true; return result; });
    await gate.entered;
    expect(scenario.watchReads.count(target)).toBe(1);
    expect(delivered).toBe(false);
    const otherTarget = { realmId: target.realmId, strandId: scenario.demoStrands.scope };
    const other = await driveOnce(route, { url, method: "POST", postData: { ...request, selector: { ...request.selector, strand_id: otherTarget.strandId } } });
    expect(other?.status).toBe(200);
    expect(scenario.watchReads.count(otherTarget)).toBe(1);
    expect(delivered).toBe(false);
  } finally {
    clearTimeout(timeout);
    gate.release();
  }
  expect(pending).toBeDefined();
  expect(await pending).toEqual({ status: 200, contentType: "application/json", body: current });
  scenario.watchReads.failNext(target, 503, "service_unavailable");
  const failure = await driveOnce(route, { url, method: "POST", postData: request });
  expect(failure?.status).toBe(503);
  expect(failure?.body).toMatchObject({ status: 503 });
  expect(failure?.body).not.toHaveProperty("value");
  expect(failure?.body).not.toHaveProperty("result");
  expect(await driveOnce(route, { url, method: "POST", postData: request })).toEqual({ status: 200, contentType: "application/json", body: current });
  expect(scenario.watchReads.count(target)).toBe(3);
  const foreign = structuredClone(request);
  foreign.selector.watcher_actor_id.account_id.station_id = "ak:did_core:web:other.example";
  const refused = await driveOnce(route, { url, method: "POST", postData: foreign });
  expect(refused?.status).toBe(404);
  expect(refused?.body).not.toHaveProperty("result");
  expect(scenario.watchReads.count(target)).toBe(3);
  expect(await driveOnce(route, {
    url: `https://local.host/_arkret/self/realm-state-snapshots/head/resolve`, method: "POST", postData: {stream_ref: {kind: "realm", realm_id: target.realmId}},
  })).toEqual({ status: 200, contentType: "application/json", body: fixture.snapshot });
});

test("Watch CAS validation preserves other declared conflict responses without treating them as Watch failures", () => {
  const registryPath = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "arkret", "spec", "v1", "artifacts", "registry", "error-code-registry.json");
  const registry = JSON.parse(readFileSync(registryPath, "utf8")) as {
    codes: Array<{ code: string; status: string; http_status: number; type_uri: string; title: string; default_recovery_class: string }>;
  };
  const problem = (code: string) => {
    const descriptor = registry.codes.find(entry => entry.code === code && entry.status === "active")!;
    expect(descriptor).toBeDefined();
    return { type: descriptor.type_uri, title: descriptor.title, status: descriptor.http_status, recovery_class: descriptor.default_recovery_class, detail: "Current registered conflict fixture." };
  };
  const operations = mockOperations();
  const submit = operations.find(operation => operation.operation_id === "ak.self.events.command.submit.v1")!;
  const generic = operations.find(operation => operation.operation_id === "ak.gate.account.device_pairing.command.approve.v1")!;
  expect(submit).toBeDefined();
  expect(generic).toBeDefined();
  const watch = problem("failed_precondition");
  expect(() => validateMockResponseForOperation(submit, 409, watch, "application/problem+json")).not.toThrow();
  expect(() => validateMockResponseForOperation(submit, 409, { ...watch, title: "Wrong Watch title" }, "application/problem+json")).toThrow();
  const duplicate = problem("duplicate_conflict");
  const original = structuredClone(duplicate);
  expect(() => validateMockResponseForOperation(generic, 409, problem("failed_precondition"), "application/problem+json")).not.toThrow();
  expect(() => validateMockResponseForOperation(generic, 409, duplicate, "application/problem+json")).toThrow("registered error surface");
  // Exercise the generic declared-response path under the same operation id.
  // This validator input does not add a response to the embedded inventory.
  const declared = { ...submit, responses: { ...submit.responses, "409": generic.responses["409"] } };
  expect(() => validateMockResponseForOperation(declared, 409, duplicate, "application/problem+json")).not.toThrow();
  expect(duplicate).toEqual(original);
  // Domain failures are owned by the canonical operation error map even
  // when OpenAPI lists only success responses for this operation.
  expect(() => validateMockResponseForOperation(submit, 409, duplicate, "application/problem+json")).not.toThrow();
});

test("New Root bootstrap registers its native Realm before exact historical reads", async () => {
  const captured = captureRouteHandler();
  await mockArkretApi(captured.page as never, { includeDemoRealms: false });
  const route = captured.handler();
  const fixture = inksonWire<Fixture>("mock-realm-fixture", {
    salt: 10, title: "New bootstrap Realm", plaintext_visible_services: { services: [] },
  });
  const creatorJoin = fixture.committed_events.findIndex(({ event }) => event.kind === "ak.member.state");
  const original = fixture.committed_events.slice(0, creatorJoin + 1);
  expect(original[0].event.kind).toBe("ak.realm.create");
  expect(original[0].event.scope_ref).toEqual({ kind: "realm_genesis" });
  expect(original[0].event).not.toHaveProperty("realm_id");
  const request = {
    unit_kind: "ordinary_realm_bootstrap",
    idempotency_key: "01904100-0000-7000-8000-000000000010",
    events: original.map(full => ({ event: full.event })),
  };
  const submitted = await driveOnce(route, {
    url: "https://local.host/_arkret/self/events", method: "POST", postData: request,
  });
  expect(submitted?.status).toBe(200);
  const outcome = submitted?.body as any;
  expect(outcome.status).toBe("committed");
  expect(outcome.commits).toEqual(original.map(full => full.commit));
  const realm = outcome.commits[0].stream_ref.realm_id;
  expect(realm).toBe(fixture.snapshot.manifest.realm_id);
  const head = await driveOnce(route, {
    url: `https://local.host/_arkret/self/realm-state-snapshots/head/resolve`, method: "POST", postData: {stream_ref: {kind: "realm", realm_id: realm}},
  });
  expect(head?.status).toBe(200);
  const snapshot = (head?.body as any).manifest;
  expect(snapshot.realm_id).toBe(realm);
  expect(snapshot.visible_stream_heads).toEqual([{
    stream_ref: original.at(-1)!.commit.stream_ref,
    stream_position: original.at(-1)!.commit.stream_position,
    commit_id: original.at(-1)!.commit.commit_id,
  }]);
  const scanned = await driveOnce(route, {
    url: "https://local.host/_arkret/self/streams/scan", method: "POST", postData: scanRequest(fixture),
  });
  expect(scanned?.status).toBe(200);
  expect((scanned?.body as any).committed_events).toEqual(original);
  const event = await driveOnce(route, {
    url: `https://local.host/_arkret/self/committed-events/${encodeURIComponent(original[0].event.event_id)}`, method: "GET",
  });
  expect(event?.status).toBe(200);
  expect(event?.body).toEqual(original[0]);
  const keyRequest = signerRequest(fixture);
  const keys = await driveOnce(route, {
    url: "https://local.host/_arkret/self/signer-keys/resolve", method: "POST", postData: keyRequest,
  });
  expect(keys?.status).toBe(200);
  expect(keys?.body).toMatchObject({
    request_id: keyRequest.request_id, stream_ref: keyRequest.stream_ref,
    resolutions: [{ status: "resolved", key: fixture.signer_facts[1].key, accepted_at: fixture.signer_facts[1].accepted_at }],
  });
  const other = inksonWire<Fixture>("mock-realm-fixture", { salt: 11, title: "Unregistered Realm" });
  for (const [bad, status] of [
    [{ ...keyRequest, stream_ref: other.committed_events[0].commit.stream_ref }, 404],
    [{ ...keyRequest, recipient_account_id: { ...fixture.identity.account_id, station_id: "ak:did_core:web:other.example" } }, 422],
  ] as const) {
    const rejected = await driveOnce(route, {
      url: "https://local.host/_arkret/self/signer-keys/resolve", method: "POST", postData: bad,
    });
    expect(rejected?.status).toBe(status);
    expect(rejected?.contentType).toBe("application/problem+json");
    expect(rejected?.body).not.toHaveProperty("error");
  }
});

test("Exact managed Agent current read proves never-written at the unchanged verified Realm head", async () => {
  const { fixture, route } = await mockReadFixture();
  const original = structuredClone(fixture);
  const request = {
    stream_ref: fixture.committed_events[0].commit.stream_ref,
    selector: { kind: "agent_interaction", agent_account_id: fixture.managed_agent.account_id },
  };
  const outcome = inksonWire<Record<string, any>>("mock-exact-current", { fixture, request });
  expect(outcome).toEqual({
    status: "never_written",
    governance_generation: fixture.snapshot.manifest.governance_generation,
    effective_stream_head: fixture.snapshot.manifest.visible_stream_heads.find((head: any) => head.stream_ref.kind === "realm"
      && head.stream_ref.realm_id === request.stream_ref.realm_id),
    selector: request.selector,
  });
  expect(() => validateMockSchema("schemas/exact-current-state-read.schema.json#/$defs/exact_current_state_read_response_body", outcome)).not.toThrow();
  const response = await driveOnce(route, {
    url: "https://local.host/_arkret/self/current-state/exact", method: "POST", postData: request,
  });
  expect(response?.status).toBe(200);
  expect(response?.body).toEqual(outcome);
  expect(fixture).toEqual(original);
  expect(scan(fixture).committed_events).toEqual(original.committed_events);
  expect(verify(fixture)).toEqual({ verified: true });
});

test("Exact current read rejects foreign Realm, Agent Account, selector and altered head evidence", () => {
  const fixture = build();
  const request = {
    stream_ref: fixture.committed_events[0].commit.stream_ref,
    selector: { kind: "agent_interaction", agent_account_id: fixture.managed_agent.account_id },
  };
  const other = inksonWire<Fixture>("mock-realm-fixture", { salt: 10, title: "Other current Realm" });
  for (const invalid of [
    { ...request, stream_ref: other.committed_events[0].commit.stream_ref },
    { ...request, selector: { ...request.selector, agent_account_id: fixture.identity.account_id } },
    { ...request, selector: { ...request.selector, agent_account_id: {
      ...fixture.managed_agent.account_id, station_id: fixture.identity.account_id.principal_id,
    } } },
    { ...request, selector: { kind: "moderation_state", target_ref: fixture.snapshot.manifest.realm_id } },
  ]) {
    expect(() => inksonWire("mock-exact-current", { fixture, request: invalid })).toThrow();
  }
  for (const mutation of ["generation", "head", "member Account"] as const) {
    const changed = structuredClone(fixture);
    if (mutation === "generation") changed.snapshot.manifest.governance_generation += 1;
    if (mutation === "head") changed.snapshot.manifest.visible_stream_heads[0].stream_position += 1;
    if (mutation === "member Account") {
      const current = changed.snapshot.page.entries.find((row: any) => row.selector.kind === "member_state"
        && row.selector.actor_id?.account_id?.principal_id === changed.managed_agent.account_id.principal_id);
      current.selector.actor_id.account_id.station_id = fixture.identity.account_id.principal_id;
    }
    expect(() => inksonWire("mock-exact-current", { fixture: changed, request }), mutation).toThrow();
  }
});

test("Mock read routes preserve the native snapshot, original Event and exact signer query", async () => {
  const { fixture, route } = await mockReadFixture();
  const resolved = await driveOnce(route, {
    url: "https://local.host/_arkret/self/realm-state-snapshots/head/resolve", method: "POST",
    postData: { stream_ref: fixture.committed_events[0].commit.stream_ref },
  });
  expect(resolved?.status).toBe(200);
  expect(resolved?.body).toEqual(fixture.snapshot);
  const response = await driveOnce(route, {
    url: `https://local.host/_arkret/self/realm-state-snapshots/${encodeURIComponent(fixture.snapshot.manifest.snapshot_id)}`, method: "GET",
  });
  expect(response?.status).toBe(200);
  expect(response?.body).toEqual(fixture.snapshot);
  const scanned = await driveOnce(route, {
    url: "https://local.host/_arkret/self/streams/scan", method: "POST", postData: scanRequest(fixture),
  });
  expect(scanned?.status).toBe(200);
  expect((scanned?.body as any).committed_events).toEqual(fixture.committed_events);
  const full = fixture.committed_events[1];
  const event = await driveOnce(route, {
    url: `https://local.host/_arkret/self/committed-events/${encodeURIComponent(full.event.event_id)}`, method: "GET",
  });
  expect(event?.status).toBe(200);
  expect(event?.body).toEqual(full);
  const queried = await driveOnce(route, {
    url: "https://local.host/_arkret/self/signer-keys/resolve", method: "POST", postData: signerRequest(fixture),
  });
  expect(queried?.status).toBe(200);
  expect((queried?.body as any).resolutions[0]).toMatchObject({ status: "resolved", key: fixture.signer_facts[1].key });
  const principal = await driveOnce(route, {
    url: "https://local.host/_arkret/self/account/current-principal", method: "GET",
  });
  expect(principal?.status).toBe(200);
  expect(principal?.body).toEqual({
    principal_control_realm_id: fixture.identity.principal_control_realm_id,
    resolution_projection: fixture.identity.resolution,
  });
});

function subscribeEvents(fixture: Fixture, options: Record<string, unknown> = {}) {
  return {
    method: "POST", url: "https://local.host/_arkret/self/committed-events/subscribe",
    postData: { stream_refs: [fixture.committed_events[0].commit.stream_ref], ...options },
  };
}

function subscribeAccount(postData: Record<string, unknown> = {}) {
  return { method: "POST", url: "https://local.host/_arkret/self/account/subscribe", postData };
}

test("Mock account and committed Event streams retain the native Realm cut without mixing root Events", async () => {
  const { fixture, route } = await mockReadFixture();
  const account = await driveOnce(route, subscribeAccount());
  expect(account?.status).toBe(200);
  const accountFrames = decodeStreamFrames(account?.body);
  const delta = accountFrames.find(frame => frame.kind === "delta");
  if (!delta) throw new Error("native Account stream has no delta frame");
  const realm = delta.realms[fixture.snapshot.manifest.realm_id];
  expect(realm.committed_events).toEqual(fixture.committed_events);
  expect(realm.current).toEqual(fixture.account_entry.current);
  const stream = await driveOnce(route, subscribeEvents(fixture));
  expect(stream?.status).toBe(200);
  const frames = decodeStreamFrames(stream?.body);
  expect(frames).toEqual([{ kind: "checkpoint", cursor: currentCommittedCursor(fixture), stream_heads: fixture.snapshot.manifest.visible_stream_heads }]);
  expect(scan(fixture).committed_events).toEqual(fixture.committed_events);
});

test("Mock committed Event live-only subscriptions never replay history or complete catchup", async () => {
  const { fixture, route } = await mockReadFixture();

  const cursor = currentCommittedCursor(fixture);
  for (const after of [undefined, cursor]) {
    const response = await driveOnce(route, subscribeEvents(fixture, { catchup_requested: false, after }));

    expect(response?.status).toBe(200);
    const frames = decodeStreamFrames(response?.body);
    expect(frames).toEqual([{ kind: "checkpoint", cursor, ...(after === undefined ? { stream_heads: fixture.snapshot.manifest.visible_stream_heads } : {}) }]);
    for (const frame of frames) validateMockSchema("schemas/committed-event-subscribe-frame.schema.json", frame);
  }
});

test("Mock empty committed Event continuation defaults to live-only and completes only explicit catchup", async () => {
  const { fixture, route } = await mockReadFixture();
  const base = subscribeEvents(fixture);
  const initial = await driveOnce(route, base);
  expect(initial?.status).toBe(200);
  const checkpoint = decodeStreamFrames(initial?.body);
  const cursor = currentCommittedCursor(fixture);
  expect(checkpoint).toEqual([{ kind: "checkpoint", cursor, stream_heads: fixture.snapshot.manifest.visible_stream_heads }]);
  for (const catchup_requested of [undefined, true]) {
    const response = await driveOnce(route, subscribeEvents(fixture, { after: cursor, catchup_requested }));

    expect(response?.status).toBe(200);
    const frames = decodeStreamFrames(response?.body);
    expect(frames).toEqual([
      { kind: "checkpoint", cursor },
      ...(catchup_requested ? [{ kind: "catchup_complete", cursor }] : []),
    ]);
    for (const frame of frames) validateMockSchema("schemas/committed-event-subscribe-frame.schema.json", frame);
  }
  for (const query of [{catchup_requested:true}, {catchup_requested:true, after:"ak:cursor:not-issued"}, {after:"ak:cursor:not-issued"}]) {
    await expect(driveOnce(route, subscribeEvents(fixture, query))).rejects.toThrow();

  }
  const other = inksonWire<Fixture>("mock-realm-fixture", { salt: 11, title: "Other selector Realm" });
  const otherScope = subscribeEvents(other);
  expect((await driveOnce(route, otherScope))?.status).toBe(200);
  await expect(driveOnce(route, subscribeEvents(other, { catchup_requested: true, after: cursor }))).rejects.toThrow("replay from this cursor is not implemented");
  const actor_ids = [{ kind: "account", account_id: fixture.identity.account_id }];
  const actorScope = subscribeEvents(fixture, { actor_ids });
  const actorInitial = await driveOnce(route, actorScope);
  expect(actorInitial?.status).toBe(200);
  expect(decodeStreamFrames(actorInitial?.body).map(frame => frame.kind)).toEqual(["checkpoint"]);
  await expect(driveOnce(route, subscribeEvents(fixture, { actor_ids, catchup_requested: true, after: cursor }))).rejects.toThrow("replay from this cursor is not implemented");
  const assertDeniedWithoutFacts = (response: Awaited<ReturnType<typeof driveOnce>>) => {
    expect(response?.status).toBe(403);
    expect(response?.contentType).toBe("application/problem+json");
    expect(response?.body).toMatchObject({ type: "https://arkret.org/problems/capability_denied", status: 403 });
    expect(Object.keys(response?.body as object).sort()).toEqual(["detail", "recovery_class", "status", "title", "type"]);
    const operation = mockOperations().find(operation => operation.operation_id === "ak.self.committed_event.stream.subscribe.v1")!;
    expect(() => validateMockResponseForOperation(operation, 403, response?.body, "application/problem+json")).not.toThrow();
  };
  const missing = inksonWire<Fixture>("mock-realm-fixture", { salt: 13, title: "Unregistered native Realm" });
  assertDeniedWithoutFacts(await driveOnce(route, subscribeEvents(missing, { after: cursor, catchup_requested: true })));
  const foreignSubject = captureRouteHandler();
  await mockArkretApi(foreignSubject.page as never, { accountPrincipalId: "did:web:bob.example" });
  assertDeniedWithoutFacts(await driveOnce(foreignSubject.handler(), subscribeEvents(fixture, { after: cursor, catchup_requested: true })));
  for (const options of [{}, {
    currentDeviceId: "ak:device:01964137-0000-7000-8000-0000000000b2",
  }]) {
    const unissued = captureRouteHandler();
    await mockArkretApi(unissued.page as never, options);
    await expect(driveOnce(unissued.handler(), subscribeEvents(fixture, { after: cursor, catchup_requested: true }))).rejects.toThrow();
  }
  const aborted: Array<string | undefined> = [];
  let fulfilled = 0;
  const pending = driveOnce(route, {
    ...base, onAbort: code => aborted.push(code), onFulfill: () => { fulfilled += 1; },
  });
  const revoke = { request_id: "ak:request:01904100-0000-7000-8000-000000000001" };
  validateMockSchema("schemas/account-operations.schema.json#/$defs/session_revoke_request_body", revoke);
  const revoked = await driveOnce(route, {
    url: "https://local.host/_arkret/gate/account/session-grants/revoke", method: "POST", postData: revoke,
  });
  expect(revoked?.status).toBe(200);
  expect(await pending).toBeNull();
  expect(aborted).toEqual(["aborted"]);
  expect(fulfilled).toBe(0);
  await expect(driveOnce(route, subscribeEvents(fixture, { after: cursor, catchup_requested: true }))).rejects.toThrow("replay from this cursor is not implemented");

  const closing = captureRouteHandler();
  await mockArkretApi(closing.page as never);
  const active = closing.handler();
  const issued = await driveOnce(active, base);
  const issuedCursor = decodeStreamFrames(issued?.body)[0].cursor;
  const closeAborted: Array<string | undefined> = [];
  let closeFulfilled = 0;
  const closingPoll = driveOnce(active, {
    ...base, onAbort: code => closeAborted.push(code), onFulfill: () => { closeFulfilled += 1; },
  });
  closing.close();
  expect(await closingPoll).toBeNull();
  expect(closeAborted).toEqual(["aborted"]);
  expect(closeFulfilled).toBe(0);
  await expect(driveOnce(active, subscribeEvents(fixture, { after: issuedCursor, catchup_requested: true }))).rejects.toThrow("replay from this cursor is not implemented");
});

test("Mock committed Event catchup replays only signed facts actually accepted after its issued native cut", async () => {
  const captured = captureRouteHandler();
  await mockArkretApi(captured.page as never, { includeDemoRealms: false });
  const route = captured.handler();
  const fixture = inksonWire<Fixture>("mock-realm-fixture", {
    salt: 10, title: "Incremental replay Realm", board: true,
    plaintext_visible_services: { services: [] },
  });
  const creatorJoin = fixture.committed_events.findIndex(({ event }) => event.kind === "ak.member.state");
  expect(creatorJoin).toBeGreaterThan(0);
  const prefix = fixture.committed_events.slice(0, creatorJoin + 1);
  const bootstrap = await driveOnce(route, {
    url: "https://local.host/_arkret/self/events", method: "POST", postData: {
      unit_kind: "ordinary_realm_bootstrap", idempotency_key: "01904100-0000-7000-8000-000000000011",
      events: prefix.map(full => ({ event: full.event })),
    },
  });
  expect(bootstrap?.status).toBe(200);
  expect((bootstrap?.body as any).commits).toEqual(prefix.map(full => full.commit));
  const base = subscribeEvents(fixture);
  const initial = await driveOnce(route, base);
  expect(initial?.status).toBe(200);
  const initialFrames = decodeStreamFrames(initial?.body);
  expect(initialFrames).toHaveLength(1);
  expect(initialFrames[0].kind).toBe("checkpoint");
  const cursor = initialFrames[0].cursor;
  const next = fixture.committed_events[prefix.length];
  expect(next).toBeDefined();
  const accepted = await driveOnce(route, {
    url: "https://local.host/_arkret/self/events", method: "POST", postData: { event: next.event },
  });
  expect(accepted?.status).toBe(200);
  expect((accepted?.body as any).status).toBe("committed");
  expect((accepted?.body as any).commit).toEqual(next.commit);
  const live = await driveOnce(route, subscribeEvents(fixture, { after: cursor, catchup_requested: false }));
  expect(live?.status).toBe(200);
  const checkpoint = decodeStreamFrames(live?.body);
  expect(checkpoint.map(frame => frame.kind)).toEqual(["checkpoint"]);
  expect(checkpoint[0].cursor).not.toBe(cursor);
  const resumed = await driveOnce(route, subscribeEvents(fixture, { after: cursor, catchup_requested: true }));
  expect(resumed?.status).toBe(200);
  const frames = decodeStreamFrames(resumed?.body);
  expect(frames.map(frame => frame.kind)).toEqual(["committed_event", "checkpoint", "catchup_complete"]);
  expect(frames.filter(frame => frame.kind === "committed_event").map(frame => frame.payload)).toEqual([next]);
  expect(frames[0]).not.toHaveProperty("cursor");
  expect(frames.slice(1).every(frame => frame.cursor === checkpoint[0].cursor)).toBe(true);
  for (const frame of frames) validateMockSchema("schemas/committed-event-subscribe-frame.schema.json", frame);
  const empty = await driveOnce(route, subscribeEvents(fixture, { after: checkpoint[0].cursor, catchup_requested: true }));
  expect(empty?.status).toBe(200);
  expect(decodeStreamFrames(empty?.body)).toEqual([
    { kind: "checkpoint", cursor: checkpoint[0].cursor },
    { kind: "catchup_complete", cursor: checkpoint[0].cursor },
  ]);
  const scanned = await driveOnce(route, {
    url: "https://local.host/_arkret/self/streams/scan", method: "POST", postData: scanRequest(fixture),
  });
  expect(scanned?.status).toBe(200);
  expect((scanned?.body as any).committed_events).toEqual([...prefix, next]);
});

test("Account subscription emits schema-valid delta frames and catchup completion only when requested", async () => {
  const { route } = await mockReadFixture();
  let issuedCursor: string | undefined;
  for (const resume of [false, true]) {
    for (const catchup of [undefined, true, false]) {
      const after = resume ? issuedCursor : undefined;
      if (resume) expect(after).toBeDefined();
      const response = await driveOnce(route, subscribeAccount({ after, catchup_requested: catchup }));

      expect(response?.status).toBe(200);
      const frames = decodeStreamFrames(response?.body);
      expect(frames.map(frame => frame.kind), `resume=${resume}, catchup=${catchup}`).toEqual(
        catchup ? ["delta", "catchup_complete"] : ["delta"],
      );
      const roundCursor = frames[0].cursor;
      expect(typeof roundCursor).toBe("string");
      if (after !== undefined) {
        expect(roundCursor).toBe(after);
        expect(frames[0].realms).toBeUndefined();
      }
      for (const frame of frames) {
        expect(frame.cursor).toBe(roundCursor);
        expect(() => validateMockSchema("schemas/account-subscribe-frame.schema.json", frame)).not.toThrow();
      }
      issuedCursor = roundCursor;
    }
  }
});

test("Account continuation rejects unknown and cross-filter handles without advancing its issued cut", async () => {
  const { fixture, route } = await mockReadFixture();
  const filter = { realm_ids: [fixture.snapshot.manifest.realm_id] };
  const initial = await driveOnce(route, subscribeAccount({ filter }));

  expect(initial?.status).toBe(200);
  const issuedCursor = decodeStreamFrames(initial?.body)[0].cursor;
  for (const rejected of [
    { filter, after: "ak:cursor:not-issued" },
    { filter: { realm_ids: [] }, after: issuedCursor },

  ]) {
    const response = await driveOnce(route, subscribeAccount(rejected));

    expect(response?.status).toBe(400);
    expect(response?.body).toMatchObject({
      type: "https://arkret.org/problems/stream_resync_required", status: 400,
      reason_code: "cursor_integrity_invalid", recovery_class: "resync_state_and_rebase",
    });
    expect(() => validateMockSchema("schemas/http-problem-details.schema.json", response?.body)).not.toThrow();
  }
  const resumed = await driveOnce(route, subscribeAccount({ filter, after: issuedCursor }));

  expect(resumed?.status).toBe(200);
  const frames = decodeStreamFrames(resumed?.body);
  expect(frames).toEqual([{ kind: "delta", cursor: issuedCursor }]);
  expect(() => validateMockSchema("schemas/account-subscribe-frame.schema.json", frames[0])).not.toThrow();
});

test("founding PCR sources obey the public committed Event schema without private DID refs", async () => {
  const fixture = build();
  validateMockSchema("schemas/service-operation-dtos.schema.json#/$defs/CommittedEventView", fixture.source_create);
  expect(fixture.source_create.event.semantic_refs).toBeUndefined();
  expect(fixture.source_create.event.payload.object.founding_device_descriptor.hpke_key).toMatch(/^z6LS[1-9A-HJ-NP-Za-km-z]{44}$/);
  const invalid = structuredClone(fixture.source_create);
  invalid.event.semantic_refs = [{ id: fixture.identity.inception_log_entry.versionId, role: "did_inception", critical: true }];
  expect(() => validateMockSchema("schemas/service-operation-dtos.schema.json#/$defs/CommittedEventView", invalid)).toThrow();
});

test("personal Sidecar reads bind an independent identity to the owner and source project", async () => {
  const owner = captureRouteHandler();
  const other = captureRouteHandler();
  const base = "https://local.host/_arkret/self/sidecars";
  try {
    await mockArkretApi(owner.page as never);
    await mockArkretApi(other.page as never, { accountPrincipalId: "did:web:bob.example" });
    const list = await driveOnce(owner.handler(), { method: "GET", url: base });
    expect(list?.status).toBe(200);
    const { sidecars } = list!.body as { sidecars: Array<{ sidecar: { id: string } }> };
    expect(sidecars).toHaveLength(1);
    const view = sidecars[0];
    expect(view.sidecar).toMatchObject({
      source_realm_id: DEMO_REALM, controller_account_id: CURRENT_ACCOUNT_ID,
    });
    const url = base + "/" + encodeURIComponent(view.sidecar.id);
    expect((await driveOnce(owner.handler(), { method: "GET", url }))?.body).toEqual(view);
    expect((await driveOnce(other.handler(), { method: "GET", url: base }))?.body).toEqual({ sidecars: [], has_more: false });
    expect((await driveOnce(other.handler(), { method: "GET", url }))?.status).toBe(404);
  } finally {
    owner.close();
    other.close();
  }
});
