import { expect, test } from "@playwright/test";
import { CURRENT_PRINCIPAL_DID, inksonWire, mockArkretApi, CURRENT_ACCOUNT_ID, PRINCIPAL_CONTROL_REALM } from "../e2e/mockArkretApi";
import { captureRouteHandler, driveOnce } from "./mockShapeDriver";

const URL = "https://local.host/_arkret/self/contacts/request";
const SEED = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
const DEVICE = "ak:device:01964137-0000-7000-8000-0000000000a1";
// A separate native WebVH/PCR anchor for the explicitly addressed peer.
// This fixture does not claim remote Station admission or a bilateral round.
const peerAnchor = inksonWire<Record<string, any>>("mock-realm-fixture", {
  salt: 10, title: "Contact peer anchor", directed_invite: true, seed_b64url: Buffer.alloc(32, 4).toString("base64url"),
});
const intent = {
  holder: CURRENT_ACCOUNT_ID, realm_id: PRINCIPAL_CONTROL_REALM, holder_did: CURRENT_PRINCIPAL_DID, device_id: DEVICE,
  peer: { kind: "human", account_id: peerAnchor.identity.account_id },
  granted_to_peer_scopes: ["invite", "direct_message", "voice_call", "video_call", "presence"],
  introduction_evidence: { kind: "explicit_address" },
  message: "  Hello from the local author  ",
};
const sign = (seed_b64url=SEED) => inksonWire<any>("contact-request-sign", { ...intent, seed_b64url });
async function fixture(options: Parameters<typeof mockArkretApi>[1] = {}) {
  const { page, handler } = captureRouteHandler();
  await mockArkretApi(page as never, { currentDeviceSigningSeedB64url: SEED, includeDemoContacts: false, ...options });
  const query = {trust_domain:"ak:trust_domain:server.local",peer:intent.peer};
  const prestate = async () => (await driveOnce(handler(), {url:"https://local.host/_arkret/self/contacts/prestate/resolve",method:"POST",postData:query}))?.body;
  expect(await prestate()).toEqual({...query,state:"never_written"});
  const signed = sign();
  const command = {signed_event:signed,introduction_evidence:intent.introduction_evidence};
  const send = async (body=command,key=body.signed_event.event_id) => (await driveOnce(handler(),{
    url:URL,method:"POST",postData:body,headers:{authorization:"Bearer sx:e2e-token","idempotency-key":key},
  }))?.body as any;
  const contacts = async () => ((await driveOnce(handler(),{url:"https://local.host/_arkret/self/contacts",method:"GET"}))?.body as any)
    .contacts.filter((row:any)=>row.peer.account_id?.principal_id===intent.peer.account_id.principal_id);
  return { signed,command,send,contacts,prestate };
}

test("Contact request preserves the signed command and frozen receipt digest across retries", async () => {
  const {signed,command,send,contacts,prestate} = await fixture();
  expect(signed.payload.peer).toEqual(intent.peer);
  expect(signed.payload.granted_to_peer_scopes).toEqual(intent.granted_to_peer_scopes);
  expect(signed.payload.message).toBe(intent.message.trim());
  const accepted = await send();
  expect(accepted).toEqual({status:"accepted",operation_kind:"request",acceptance_receipt_digest:expect.stringMatching(/^sha256:[a-f0-9]{64}$/)});
  expect(await send()).toEqual(accepted);
  expect(await prestate()).toMatchObject({state:"written_pending",own_direction_head:{version:1,head_event_id:signed.event_id}});
  const rows = await contacts();
  expect(rows).toHaveLength(1);
  expect(rows[0]).toMatchObject({peer:intent.peer,state:"pending_outgoing",request_event_id:signed.event_id,granted_by_peer_scopes:[],bidirectional_scopes:[]});
  expect(rows[0].request_message).toBeUndefined();
  expect(await send({...command,signed_event:sign()})).toMatchObject({status:"failed",reason_code:"contact_round_conflict"});
  expect(await send(command,"wrong")).toMatchObject({status:"failed",reason_code:"contact_idempotency_conflict"});
  const mutation = structuredClone(command);
  mutation.signed_event.payload.message = "changed";
  expect(await send(mutation)).toMatchObject({status:"failed",reason_code:"contact_idempotency_conflict"});
});

test("Contact request rejects changed event bytes and untrusted signatures before admission", async () => {
  const {command,send,contacts} = await fixture();
  const changed = structuredClone(command);
  changed.signed_event.payload.message="changed";
  await expect(send(changed)).rejects.toThrow();
  await expect(send({...command,signed_event:sign(Buffer.alloc(32,2).toString("base64url"))})).rejects.toThrow("signature is invalid");
  expect(await contacts()).toEqual([]);
});

test("Contact receipt is verified separately from the compact network result", async () => {
  const {command,signed} = await fixture();
  const key = inksonWire<any>("did-key-from-seed",{seed_b64url:SEED});
  const result = inksonWire<any>("contact-request-commit",{
    holder:CURRENT_ACCOUNT_ID,realm_id:PRINCIPAL_CONTROL_REALM,body:command,
    producer_verification_method:CURRENT_PRINCIPAL_DID+"#"+DEVICE,producer_public_key_b64url:key.public_key_b64url,
  });
  const original={event:signed,outcome:result.outcome,receipt:result.receipt};
  expect(inksonWire("contact-request-verify",original)).toEqual({verified:true});
  for (const mutation of ["core","event","signature","digest"]) {
    const copy=structuredClone(original);
    if (mutation==="core") copy.receipt.core.version=2;
    if (mutation==="event") copy.event.payload.message="changed";
    if (mutation==="signature") copy.receipt.signature.signature = Buffer.alloc(64, 0x5a).toString("base64url");
    if (mutation==="digest") copy.outcome.acceptance_receipt_digest="sha256:"+"0".repeat(64);
    expect(()=>inksonWire("contact-request-verify",copy)).toThrow();
  }
});

test("Contact terminal failure remains typed and replayable without creating a contact", async () => {
  const {send,contacts}=await fixture({contactRequestOutcome:"failed"});
  const rejected=await send();
  expect(rejected).toEqual({status:"failed",operation_kind:"request",reason_code:"contact_round_conflict"});
  expect(await send()).toEqual(rejected);
  expect(await contacts()).toEqual([]);
});
