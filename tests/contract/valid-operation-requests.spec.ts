import { expect, test } from "@playwright/test";
import { mockArkretApi, CURRENT_ASSISTANT_CORE_ID } from "../e2e/mockArkretApi";
import { captureRouteHandler, driveOnce, mockOperations } from "./mockShapeDriver";
import { MOCK_INSTALLS } from "./mockOperationCoverage";
import { operationProbe, VALID_REQUEST_OPERATIONS } from "./mockOperationProbes";

for (const [index, install] of MOCK_INSTALLS.entries()) {
  for (const id of VALID_REQUEST_OPERATIONS) {
    test(`valid request and closed negative for ${id} under install ${index}`, async () => {
      const captured = captureRouteHandler();
      await mockArkretApi(captured.page as never, install);
      const operation = mockOperations().find(op => op.operation_id === id)!;
      const request = await operationProbe(operation, captured.handler());
      let emitted = 0;
      await expect(driveOnce(captured.handler(), { ...request, postData: { ...(request.postData as object), obsolete: true }, onFulfill: () => { emitted += 1; } })).rejects.toThrow();
      expect(emitted).toBe(0);
      if (operation.method === "DELETE") {
        await expect(driveOnce(captured.handler(), { ...request, url: request.url.replace(/[^/]+$/, "foreign-actor"), onFulfill: () => { emitted += 1; } })).rejects.toThrow();
        expect(emitted).toBe(0);
      }
      const response = await driveOnce(captured.handler(), request);
      expect(response?.status).toBe(200);
      const body = request.postData as Record<string, any>;
      if (id.startsWith("ak.self.agent.command.")) {
        const state = id.includes("deactivate") ? "deactivated" : id.includes("resume") ? "active" : "paused";
        expect(response?.body).toEqual({ status: state });
        const current = await driveOnce(captured.handler(), { method: "GET", url: `https://local.host/_arkret/self/agents/${encodeURIComponent(CURRENT_ASSISTANT_CORE_ID)}` });
        expect((current?.body as any).agent.lifecycle).toBe(state);
      } else if (id === "ak.self.events.command.submit.v1") {
        const original = await driveOnce(captured.handler(), {
          method: "GET",
          url: `https://local.host/_arkret/self/committed-events/${encodeURIComponent(body.event.event_id)}`,
        });
        expect(original?.status).toBe(200);
        const accepted = original?.body as { event: unknown; commit: unknown };
        expect(accepted.event).toEqual(body.event);
        expect(response?.body).toEqual({ status: "duplicate", commit: accepted.commit });
      } else if (id === "ak.self.current_state.read.exact.v1") {
        expect(response?.body).toMatchObject({ status: "never_written", selector: body.selector, effective_stream_head: { stream_ref: body.stream_ref } });
      } else if (id === "ak.gate.account.device_pairing.command.create.v1") {
        expect(response?.body).toMatchObject({ device_pairing_request_id: expect.any(String), pairing_code: expect.any(String), expires_at: expect.any(String), gate_audience_uri: body.target_proof.gate_audience_uri });
      } else if (id.includes("ice_config")) {
        expect(response?.body).toMatchObject({ scope_ref: body.scope_ref, call_id: body.call_id, actor_id: body.actor_id, endpoint: body.endpoint });
      } else if (id === "ak.self.invite_receive_policy.resource.replace.v1") {
        expect(response?.body).toEqual({ revision: 1, updated_at: expect.any(String) });
        expect((await driveOnce(captured.handler(), { method: "GET", url: request.url }))?.body).toEqual(request.postData);
      } else expect(response?.body).toEqual(request.postData);
    });
  }
}
