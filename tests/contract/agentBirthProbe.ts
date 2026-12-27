import { Buffer } from "node:buffer";
import { createHash, createPrivateKey, sign } from "node:crypto";
import { inksonWire } from "../e2e/mockArkretApi";

// The fixture's controller Device uses seed 1. Issue independent signed
// competing declarations, then let the real SDK verify both Event proofs.
const canonical = (value: unknown) =>
  inksonWire<{ canonical: string }>("canonical-json", { value }).canonical;
const digest = (value: unknown) =>
  inksonWire<{ digest: string }>("sha256-canonical-json", { value }).digest;

function signature(seed: number, input: string): string {
  const key = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, seed)]),
    format: "der", type: "pkcs8",
  });
  return sign(null, Buffer.from(input), key).toString("base64url");
}

function signControllerEvent(event: Record<string, any>) {
  const { event_id: _id, producer_proof, ...envelope } = event;
  const event_digest = digest(envelope);
  const bytes = Buffer.from(event_digest.slice("sha256:".length), "hex");
  event.event_id = "ak:event:" + Buffer.concat([Buffer.of(1), bytes]).toString("base64url");
  producer_proof.signature = signature(1, "ak.event_proof.v1\n" + canonical({
    context: "ak.event_proof.v1", event_digest, actor_id: event.actor_id,
    verification_method: producer_proof.verification_method, created_at: producer_proof.created_at,
  }));
}

export function agentBirthProbe(agent: Record<string, any>, slug: string, birthSeed?: number) {
  const { requested_scope, genesis, provision } = structuredClone(agent);
  const creation = genesis.event;
  const declaration = provision.event;
  const { object, birth_anchor_assertion } = creation.payload;
  const controller = declaration.actor_id.account_id;
  if (birthSeed !== undefined) {
    const { did_key: did } = inksonWire<{ did_key: string }>("did-key-from-seed", {
      seed_b64url: Buffer.alloc(32, birthSeed).toString("base64url"),
    });
    const agent_id = did.replace("did:key:", "ak:did_core:key:");
    const requested_scope_digest = digest({
      agent_id, controller_principal_id: controller.principal_id,
      kind: "ak.agent.requested_scope_commitment.v1", requested_scope,
    });
    const head = "sha256:" + createHash("sha256").update(did).digest("hex");
    object.initial_resolution = { did, method_history_head: head, version_id: "synthetic-did-" + head };
    object.genesis_salt = Buffer.alloc(32, birthSeed).toString("base64url");
    creation.actor_id.account_id.principal_id = agent_id;
    birth_anchor_assertion.requested_scope_digest = requested_scope_digest;
    birth_anchor_assertion.signature = signature(birthSeed, "ak.agent.birth_anchor_binding.v1\n" + canonical({
      signature_algorithm: "Ed25519", agent_id, controller_account_id: controller,
      station_id: controller.station_id, genesis_salt: object.genesis_salt, requested_scope_digest,
    }));
    signControllerEvent(creation);
    Object.assign(declaration.payload, {
      agent_id, requested_scope_digest,
      principal_control_realm_id: creation.event_id.replace("ak:event:", "ak:realm:"),
    });
  }
  declaration.payload.agent_slug = slug;
  signControllerEvent(declaration);
  const request = {
    did: object.initial_resolution.did, slug, requested_scope,
    provision_event: { event: declaration }, genesis_event: { event: creation },
  };
  inksonWire("mock-agent-provision-verify", request);
  return request;
}
