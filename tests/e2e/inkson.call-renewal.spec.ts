import { expect, test } from "@playwright/test";

test("either device can renew ICE, including simultaneous restarts", async ({ page, baseURL }) => {
  // Use the same browser module as the WASM transport, with real SDP and ICE agents.
  await page.goto(new URL("/assets/rtc_peer.js", baseURL).href);
  const result = await page.evaluate(async () => {
    const {
      localDescription, applyRemoteAnswer, updateIceServers,
    } = await import(window.location.href);
    const caller = new RTCPeerConnection();
    const callee = new RTCPeerConnection();
    const peers = [caller, callee];
    const negotiate = async (initiator: RTCPeerConnection, responder: RTCPeerConnection) => {
      const offer = await localDescription(initiator, null);
      const answer = await localDescription(responder, offer);
      await applyRemoteAnswer(initiator, answer);
    };
    const username = (pc: RTCPeerConnection) =>
      pc.localDescription?.sdp.match(/^a=ice-ufrag:(\S+)/m)?.[1];
    const renewed = (previous: Array<string | undefined>) =>
      peers.every((pc, i) => pc.signalingState === "stable" && !!username(pc) && username(pc) !== previous[i]);
    try {
      caller.createDataChannel("test");
      await negotiate(caller, callee);
      const initial = peers.map(username);
      updateIceServers(callee, "[]", false);
      await negotiate(callee, caller);
      const calleeRestarted = renewed(initial);

      const previous = peers.map(username);
      peers.forEach(pc => updateIceServers(pc, "[]", false));
      const [callerOffer, calleeOffer] = await Promise.all(peers.map(pc => localDescription(pc, null)));
      const [ignored, answer] = await Promise.all([
        localDescription(caller, calleeOffer),
        localDescription(callee, callerOffer),
      ]);
      await applyRemoteAnswer(caller, answer);
      return { calleeRestarted, collisionResolved: ignored === null && renewed(previous) };
    } finally {
      peers.forEach(pc => pc.close());
    }
  });
  expect(result).toEqual({ calleeRestarted: true, collisionResolved: true });
});
