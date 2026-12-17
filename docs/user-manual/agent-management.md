# inkson — Agent Management

> How to provision and govern Agents, and how they differ from Applet Bots,
> services, Devices, and Ghost Actor provenance.

Agents are first-class principals. They get their own DID + signing key
and act under explicit capability proofs — never your personal device key.

The agent surface lives under **Settings → Agents**.

---

## 1. Concepts

| Concept | What it is |
| --- | --- |
| **Device** | A principal endpoint. It is not an Actor and has no `actor_kind`. |
| **Ghost Actor** | Provenance for an external principal mirrored through an Applet; not an `actor_kind`. |
| **Service** actor | A first-party service principal (blue badge). |
| **Agent** | A controller-provisioned Agent with its own DID/PCR and Agent Runtime (green badge). |
| **Bot** | Applet-created or Applet-hosted automation with `actor_kind="bot"` (amber badge). |
| **Private Sidecar** | A private object hosted by the controller’s home Station. A project Strand supplies context. Eligible owned Agents access the Sidecar through its own MLS group. |
| **Capability proof** | A signed grant that lets the agent invoke specific operations. 14 capability actions land in v1. |

<!-- TODO(screenshot): agents-panel-overview.png -->

---

## 2. Provision an Agent

1. Sign in on the device you want to use as the controller and set up
   account recovery.
2. Open **Agents** and choose **Create Agent**. Enter a slug, select the
   services the Agent can use and optionally add an avatar.
3. Choose **Create Agent** to submit. Inkson creates the Agent’s `did:key`
   locally. Your device signs the controller authorization and the Agent’s
   first control event, then sends them together to your Station.
4. If the connection drops, reopen Inkson with the same account on the
   same device. Inkson can retry the original signed request. The avatar
   is published separately once the Station confirms creation.
5. Open the Agent’s details to get its runtime target. Check the runtime
   key and its permissions before approving it.

<!-- TODO(screenshot): agent-provision-wizard.png -->

---

## 3. Day-to-day operations

Each agent row exposes:

- **Pause / Resume** — temporarily revoke without deleting the agent.
- **Rotate key** — issue a fresh signing key while preserving the DID.
- **Attach / Detach grant** — bind / unbind individual capability proofs.
- **Sidecar ensure** — reconcile the Realm-private Sidecar and its eligible Agent access.
- **Deactivate** — permanent revocation. Type `DEACTIVATE` to confirm.

<!-- TODO(screenshot): agent-admin-actions.png -->

---

## 4. Action approval

When an agent requests a capability action you'll see an
`ActionApproveDialog` with:

- **Payload digest** — sha256 of the requested operation.
- **Expiry** — single-use nonce window.
- **Sidecar exposure disclosure** — `AKP-0009 §3 invariant 10`. Read it.

<!-- TODO(screenshot): action-approve-dialog.png -->

Approving emits the canonical agent action-approval event bound to the
request digest and single-use nonce. Accountability remains anchored by
the agent signature, `agent_context`, and the referenced grant.

---

## 5. Audit trail

Visit `/audit` and filter by the agent's DID. Agent-authored events retain
their signer, `agent_context`, and authorization reference so operators can
trace execution back to its controller grant.

<!-- TODO(screenshot): agent-audit-verify-result.png -->

---

## 6. Revoke / decommission

1. Click **Deactivate** on the agent row.
2. Type `DEACTIVATE` in the confirmation field.
3. Click **Confirm — destructive**.
4. inkson publishes the canonical agent deactivate operation. The agent
   can no longer be summoned by any controller.

<!-- TODO(screenshot): agent-deactivate-confirm.png -->

After deactivation:

- The Agent is removed from derived Sidecar access; new addressing is blocked while MLS removal and epoch rotation reconcile.

---

## 7. Safety checklist

Before granting a capability:

- [ ] Capability scope is the minimum required for the agent's job.
- [ ] Expiry is set (none of the 14 actions should be open-ended).
- [ ] Sidecar exposure disclosure was read and acknowledged.
- [ ] You have a deactivation path on this device (don't grant from a
      device you cannot revoke from).
