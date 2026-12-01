import { expect, test } from "@playwright/test";
import { CURRENT_ACCOUNT_ID, CURRENT_PRINCIPAL_DID, PRINCIPAL_CONTROL_REALM, inksonWire } from "./mockArkretApi";
import { byClass, dismissBlockingRecoveryModal, registerStrandsBeforeEach } from "./strandsHarness";

const device = "ak:device:01964137-0000-7000-8000-0000000000a1";
const peerSeed = Buffer.alloc(32, 4).toString("base64url");
const peer = inksonWire<Record<string, any>>("mock-realm-fixture", {
  salt: 10, title: "Incoming contact", seed_b64url: peerSeed,
}).identity;
const ceremony = inksonWire<Record<string, any>>("contact-ceremony-fixture", {
  response_scopes: ["invite", "direct_message", "voice_call", "video_call", "presence"],
  requester: { account_id: peer.account_id, realm_id: peer.principal_control_realm_id,
    verification_method: `${peer.did}#${device}`, seed_b64url: peerSeed },
  responder: { account_id: CURRENT_ACCOUNT_ID, realm_id: PRINCIPAL_CONTROL_REALM,
    verification_method: `${CURRENT_PRINCIPAL_DID}#${device}`, seed_b64url: Buffer.alloc(32, 1).toString("base64url") },
});

registerStrandsBeforeEach({ contactCeremony: ceremony, preseedRecoveryMaterial: true });

for (const verb of ["accept", "reject"] as const) {
  test(`Contacts badge clears after confirmed ${verb}`, async ({ page }) => {
    if (verb === "reject") await page.setViewportSize({ width: 390, height: 844 });
    await dismissBlockingRecoveryModal(page);
    const rail = byClass(page, "rail-contacts");
    const badge = byClass(rail, "rail-notification-badge");
    await expect(badge).toHaveText("1");
    await rail.click();
    const requests = byClass(page, "contact-requests");
    await expect(requests).toBeVisible();
    await expect(badge).toHaveText("1");
    await byClass(requests, `contact-${verb}`).click();
    await expect(requests).toHaveCount(0);
    await expect(badge).toHaveCount(0);
  });
}
