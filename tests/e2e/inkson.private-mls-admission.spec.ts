import { readFile } from "node:fs/promises";
import { expect, test, type Page } from "@playwright/test";
import { DEMO_INVITE_ID } from "./mockArkretApi";
import {
  byClass, CURRENT_ACCOUNT_ACTOR_ID, gotoAndDismissRecovery, registerStrandsBeforeEach,
} from "./strandsHarness";

registerStrandsBeforeEach({ invitePreview: "disclosed", preseedRecoveryMaterial: true });

async function openAdmission(page: Page, realm: string) {
  await gotoAndDismissRecovery(page, "/account/invite-locator");
  const panel = byClass(page, "account-invite-page");
  await expect(panel.getByRole("heading", { name: "Private MLS admission" })).toBeVisible();
  await panel.getByRole("textbox", { name: "Realm ID", exact: true }).fill(realm);
  return panel;
}

test("private admission exports and reimports the same device-signed invitation Event", async ({ page }, info) => {
  await gotoAndDismissRecovery(page, "/");
  await byClass(page, "rail-realms").click();
  const invitation = byClass(page, "realm-invitation");
  await byClass(invitation, "notice-title").click();
  const realm = await byClass(invitation, "notice-identity").filter({ hasText: /^ak:realm:/ }).innerText();

  let panel = await openAdmission(page, realm);
  await panel.getByRole("button", { name: "Prepare the next join for private admission" }).click();
  await expect(panel.getByText("Saved to private device storage", { exact: true })).toBeVisible();

  await byClass(page, "rail-realms").click();
  await invitation.getByRole("button", { name: "Join Realm", exact: true }).click();
  await expect(invitation).toContainText("Signed membership Event saved on this device.");

  panel = await openAdmission(page, realm);
  const step = byClass(panel, "admission-operation").getByRole("combobox");
  const load = "Load the saved signed membership Event";
  await step.click();
  await page.getByRole("option", { name: load, exact: true }).click();
  await panel.getByRole("button", { name: load, exact: true }).click();
  const save = panel.getByRole("button", { name: "Export signed JSON" });
  await expect(save).toBeEnabled();
  const [download] = await Promise.all([page.waitForEvent("download"), save.click()]);
  expect(download.suggestedFilename()).toBe("mls-member-event.json");
  const path = info.outputPath(download.suggestedFilename());
  await download.saveAs(path);
  const original = await readFile(path, "utf8");
  expect(JSON.parse(original)).toMatchObject({
    kind: "ak.invite.accept",
    event_id: expect.stringMatching(/^ak:event:/),
    realm_id: realm,
    actor_id: CURRENT_ACCOUNT_ACTOR_ID,
    payload: { invite_id: DEMO_INVITE_ID },
    producer_proof: {
      event_digest: expect.stringMatching(/^sha256:[a-f0-9]{64}$/),
      jws: expect.stringMatching(/^[-\w]+\.\.[-\w]+$/),
    },
  });

  const finish = "End local preparation";
  await step.click();
  await page.getByRole("option", { name: finish, exact: true }).click();
  const openFile = panel.getByRole("button", { name: "Open JSON file" });
  await expect(openFile).toBeVisible();
  const [chooser] = await Promise.all([
    page.waitForEvent("filechooser"),
    openFile.click(),
  ]);
  await chooser.setFiles(path);
  await expect(panel.getByRole("textbox", { name: /^Previously exported membership event/ })).toHaveValue(original);
  await panel.getByRole("button", { name: finish, exact: true }).click();
  await expect(panel.getByText("Saved to private device storage", { exact: true })).toBeVisible();
  await expect(save).toBeDisabled();
});
