import { expect, test } from "@playwright/test";
import {
  CURRENT_ASSISTANT_CORE_ID,
  mockArkretApi,
  validateMockSchema,
} from "../e2e/mockArkretApi";
import { captureRouteHandler, driveOnce } from "./mockShapeDriver";

const ASSISTANT_ID = CURRENT_ASSISTANT_CORE_ID;
const ASSISTANT_URL = `https://local.host/_arkret/self/agents/${encodeURIComponent(ASSISTANT_ID)}`;

for (const binding of ["missing", "mismatched"] as const) {
  test(`deactivation ${binding} binding fixture preserves the selected Agent`, async () => {
    const { page, handler } = captureRouteHandler();
    await mockArkretApi(page as never, { assistantKeyBinding: binding });
    const response = await driveOnce(handler(), {
      url: ASSISTANT_URL, method: "GET",
    });
    const body = response?.body as Record<string, any>;
    if (binding === "missing") {
      expect(response?.status).toBe(503);
      expect(body.type).toContain("temporarily_unavailable");
    } else {
      expect(response?.status).toBe(200);
      expect(body.agent.agent_id).toBe(ASSISTANT_ID);
      expect(body.agent.lifecycle).toBe("active");
      expect(body.key_state.agent_id).not.toBe(ASSISTANT_ID);
    }
  });
}

test("invalid deactivation submission cannot mutate the Agent fixture", async () => {
  const { page, handler } = captureRouteHandler();
  await mockArkretApi(page as never);
  await expect(
    driveOnce(handler(), {
      url: "https://local.host/_arkret/self/events",
      method: "POST",
      postData: { event: { kind: "ak.self.agent.deactivate" }, key_revocation_events: [] },
    }),
  ).rejects.toThrow("self_submit_request_body");
  const response = await driveOnce(handler(), {
    url: ASSISTANT_URL, method: "GET",
  });
  const body = response?.body as Record<string, any>;
  expect(body.agent.lifecycle).toBe("active");
  expect(body.key_state.active_authorizations).toHaveLength(1);
});

test("Agent lifecycle success requires the covering commit", () => {
  const schema = "schemas/authority-commit-operations.schema.json#/$defs/submit_response_body";
  for (const status of ["deactivated", "committed", "duplicate"]) {
    expect(() => validateMockSchema(schema, { status })).toThrow();
  }
});
