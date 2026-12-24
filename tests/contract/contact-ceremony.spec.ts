import { expect, test } from "@playwright/test";
import {
  CURRENT_ACCOUNT_ID, CURRENT_PRINCIPAL_DID, PRINCIPAL_CONTROL_REALM,
  inksonWire, mockArkretApi,
} from "../e2e/mockArkretApi";
import { captureRouteHandler, driveOnce } from "./mockShapeDriver";

const seed = Buffer.alloc(32, 1).toString("base64url");
const device = "ak:device:01964137-0000-7000-8000-0000000000a1";
const peerSeed = Buffer.alloc(32, 2).toString("base64url");
const peer = inksonWire<Record<string, any>>("mock-realm-fixture", {
  salt: 10, title: "incoming Contact source", directed_invite: true, seed_b64url: peerSeed,
});
const build = () => inksonWire<Record<string, any>>("contact-ceremony-fixture", {
  requester: { account_id: peer.identity.account_id, realm_id: peer.identity.principal_control_realm_id,
    verification_method: `${peer.identity.did}#${device}`, seed_b64url: peerSeed },
  responder: { account_id: CURRENT_ACCOUNT_ID, realm_id: PRINCIPAL_CONTROL_REALM,
    verification_method: `${CURRENT_PRINCIPAL_DID}#${device}`, seed_b64url: seed },
});

test("bounded Contact current and original scope grants verify with real SDK consumers", () => {
  expect(inksonWire("contact-ceremony-verify", build())).toEqual({
    verified: true, response: true, reject: true, scope_update: true, tombstone: true,
  });
});

for (const target of ["receipt", "producer", "source", "round", "predecessor", "current", "history", "response_lineage"] as const) {
  test(`bilateral Contact rejects tampered ${target}`, () => {
    const m = build();
    const f = m.ceremony;
    if (target === "receipt") f.response.response_receipt.request_receipt.core.revision = 2;
    if (target === "producer") f.response.signed_event.producer_proof.signature = Buffer.alloc(64, 0x5a).toString("base64url");
    if (target === "source") f.scope_update.lineage.signature.signature = Buffer.alloc(64, 0x5a).toString("base64url");
    if (target === "round") f.round.contact_round.sorted_pair_member_ids.reverse();
    if (target === "predecessor") f.tombstone.signed_event.payload.predecessor_event_id = f.request.signed_event.event_id;
    if (target === "current") f.round.current_proofs[1] = f.round.current_proofs[0];
    if (target === "history") m.history.has_more = true;
    if (target === "response_lineage") f.response_lineage.signature.signature = Buffer.alloc(64, 0x5a).toString("base64url");
    expect(() => inksonWire("contact-ceremony-verify", m)).toThrow();
  });
}

async function install() {
  const material = build();
  const captured = captureRouteHandler();
  await mockArkretApi(captured.page as never, { contactCeremony: material, currentDeviceSigningSeedB64url: seed });
  const handler = captured.handler();
  const invoke = (kind: string, body: any, key = body.signed_event.event_id) => driveOnce(handler, {
    url: "https://local.host/_arkret/self/contacts/" + (kind === "response" ? "respond" : kind.replace("_", "/")),
    method: "POST", postData: body, headers: { authorization:"Bearer sx:e2e-token", "idempotency-key": key },
  });
  const command = (kind: string) => ({signed_event:material.ceremony[kind].signed_event});
  const finish = async (kind: string) => {
    const query = { peer:material.requester, trust_domain:"ak:trust_domain:server.local" };
    const state = (await driveOnce(handler,{url:"https://local.host/_arkret/self/contacts/prestate/resolve", method:"POST",postData:query}))?.body as any;
    const body = command(kind);
    if (kind === "response" || kind === "reject") {
      expect(state.state).toBe("never_written");
      expect(state.inbound_pending_request.request_event_id).toBe(body.signed_event.payload.request_event_id);
      expect(state.inbound_pending_request.acceptance_receipt_digest).toBe(body.signed_event.payload.request_acceptance_receipt_digest);
    } else {
      expect(state.state).toBe("active");
      expect(state.own_direction_head.head_event_id).toBe(body.signed_event.payload.predecessor_event_id);
      expect(state.own_direction_head.revision+1).toBe(body.signed_event.payload.revision);
    }
    const accepted = (await invoke(kind,body))?.body as Record<string, any>;
    expect(accepted.status).toBe("accepted");
    expect(accepted).not.toHaveProperty("operation_kind");
    if (kind !== "reject") expect(accepted).toMatchObject({head_event_id:body.signed_event.event_id,revision:body.signed_event.payload.revision});
    expect((await invoke(kind,body))?.body).toEqual(accepted);
    expect((await invoke(kind,body,"different"))?.body).toMatchObject({ status: "failed", reason_code: "contact_idempotency_conflict" });
    return accepted;
  };
  const rows = async () => ((await driveOnce(handler, { url: "https://local.host/_arkret/self/contacts", method: "GET" }))?.body as any)
    .contacts.filter((row: any) => row.peer.account_id?.principal_id === material.requester.account_id.principal_id);
  return { material, command, invoke, finish, rows };
}

test("mock accepts response, scope narrowing and terminal with exact replay and bilateral material", async () => {
  const f = await install();
  expect(await f.rows()).toMatchObject([{ state: "pending_incoming" }]);
  const response = await f.finish("response");
  expect(response.acceptance_receipt_digest).toMatch(/^sha256:[a-f0-9]{64}$/);
  expect(await f.rows()).toMatchObject([{ state: "accepted", bidirectional_scopes: ["invite", "direct_message"] }]);
  await f.finish("scope_update");
  expect(await f.rows()).toMatchObject([{ state: "accepted", bidirectional_scopes: ["direct_message"] }]);
  await f.finish("tombstone");
  expect(await f.rows()).toMatchObject([{ state: "tombstoned", bidirectional_scopes: [] }]);
  expect((await f.invoke("reject", f.command("reject")))?.body).toMatchObject({ status: "failed", reason_code: "contact_terminal" });
});

test("mock rejection binds the original incoming receipt without granting an accepted round", async () => {
  const f = await install();
  const reject = await f.finish("reject");
  expect(reject.acceptance_receipt_digest).toMatch(/^sha256:[a-f0-9]{64}$/);
  expect(await f.rows()).toMatchObject([{ state: "rejected", bidirectional_scopes: [] }]);
  expect((await f.invoke("response", f.command("response")))?.body).toMatchObject({ status: "failed", reason_code: "contact_lineage_conflict" });
});
