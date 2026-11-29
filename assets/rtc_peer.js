// Each leg refreshes on its own Station's schedule. Serialize SDP changes so
// overlapping restarts resolve to the caller's offer on both devices.
const negotiations = new WeakMap();

function serializeDescription(pc, operation) {
  const negotiation = negotiations.get(pc);
  const result = negotiation.pending.then(operation);
  negotiation.pending = result.catch(() => {});
  return result;
}

export function localDescription(pc, remoteOffer) {
  if (!negotiations.has(pc)) {
    negotiations.set(pc, { polite: remoteOffer != null, pending: Promise.resolve() });
  }
  return serializeDescription(pc, async () => {
    if (remoteOffer != null) {
      if (pc.signalingState !== "stable" && !negotiations.get(pc).polite) return null;
      // The answering leg implicitly rolls back its simultaneous local offer.
      await pc.setRemoteDescription({ type: "offer", sdp: remoteOffer });
    } else if (pc.signalingState !== "stable") {
      return null;
    }
    await pc.setLocalDescription();
    return pc.localDescription.sdp;
  });
}

export function applyRemoteAnswer(pc, sdp) {
  return serializeDescription(pc, () => pc.setRemoteDescription({ type: "answer", sdp }));
}

export function attachPeerMedia(pc) {
  const elements = new Set();
  pc.addEventListener("track", ({ track }) => {
    const host = document.querySelector(".call-remote-media");
    if (!host) return;
    const element = document.createElement(track.kind);
    element.autoplay = true;
    element.playsInline = true;
    element.srcObject = new MediaStream([track]);
    elements.add(element);
    host.append(element);
    track.addEventListener("ended", () => {
      element.remove();
      elements.delete(element);
    }, { once: true });
  });
  const cleanup = () => {
    for (const element of elements) {
      element.srcObject = null;
      element.remove();
    }
    elements.clear();
  };
  pc.addEventListener("connectionstatechange", () => {
    if (["closed", "failed"].includes(pc.connectionState)) cleanup();
  });
  pc.addEventListener("inkson-call-close", cleanup, { once: true });
}

export function detachPeerMedia(pc) {
  pc.dispatchEvent(new Event("inkson-call-close"));
}

export function updateIceServers(pc, servers, relay) {
  const configuration = pc.getConfiguration();
  configuration.iceServers = JSON.parse(servers);
  configuration.iceTransportPolicy = relay ? "relay" : "all";
  pc.setConfiguration(configuration);
  pc.restartIce();
}
