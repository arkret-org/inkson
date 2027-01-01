import { expect, test } from "@playwright/test";

test("early ICE is applied on both peers after their remote description", async ({ page, baseURL }) => {
  await page.goto(new URL("/assets/rtc_peer.js", baseURL).href);
  const result = await page.evaluate(async () => {
    const { localDescription, applyRemoteAnswer, addRemoteCandidate } = await import(location.href);
    const caller = new RTCPeerConnection();
    const callee = new RTCPeerConnection();
    const candidates = (peer: RTCPeerConnection) => new Promise<RTCIceCandidate[]>((resolve, reject) => {
      const gathered: RTCIceCandidate[] = [];
      peer.onicecandidate = ({ candidate }) => {
        if (candidate) gathered.push(candidate);
        else if (gathered.length) resolve(gathered);
        else reject(new Error("No local ICE candidate"));
      };
    });
    try {
      const outgoing = candidates(caller);
      const incoming = candidates(callee);
      const channel = caller.createDataChannel("delivery");
      const connected = new Promise<void>((resolve, reject) => {
        channel.onopen = () => resolve();
        channel.onerror = () => reject(new Error("Connection failed"));
      });
      const offer = await localDescription(caller, null);
      for (const ice of await outgoing) addRemoteCandidate(callee, ice);
      const answer = await localDescription(callee, offer);
      const batch = await incoming;
      // The Rust inbox dispatches the async answer before draining the same batch.
      const pending = Promise.resolve().then(() => applyRemoteAnswer(caller, answer));
      for (const ice of batch) addRemoteCandidate(caller, ice);
      await pending;
      await connected;
      return [caller, callee].map(peer => peer.remoteDescription?.sdp.includes("a=candidate:"));
    } finally {
      caller.close();
      callee.close();
    }
  });
  expect(result).toEqual([true, true]);
});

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
