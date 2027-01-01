// Each leg refreshes on its own Station's schedule. Serialize SDP changes so
// overlapping restarts resolve to the caller's offer on both devices.
const negotiations = new WeakMap();
const earlyCandidates = new WeakMap();

async function addCandidate(pc, ice) {
  try {
    await pc.addIceCandidate(ice);
  } catch {
    // A candidate from a superseded ICE generation must not abort the new SDP.
    if (pc.signalingState !== "closed") console.warn("Rejected remote ICE candidate");
  }
}

export function addRemoteCandidate(pc, ice) {
  if (pc.signalingState === "closed") return;
  if (!pc.remoteDescription) {
    // An inbox batch can contain both the answer and its first candidates.
    // The async SDP task may not have started yet.
    const queued = earlyCandidates.get(pc) ?? [];
    if (queued.length < 256) queued.push(ice);
    earlyCandidates.set(pc, queued);
    return;
  }
  return serializeDescription(pc, () => addCandidate(pc, ice));
}

async function installRemoteDescription(pc, description) {
  await pc.setRemoteDescription(description);
  const queued = earlyCandidates.get(pc) ?? [];
  earlyCandidates.delete(pc);
  for (const ice of queued) await addCandidate(pc, ice);
}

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
      await installRemoteDescription(pc, { type: "offer", sdp: remoteOffer });
    } else if (pc.signalingState !== "stable") {
      return null;
    }
    await pc.setLocalDescription();
    return pc.localDescription.sdp;
  });
}

export function applyRemoteAnswer(pc, sdp) {
  return serializeDescription(pc, () => installRemoteDescription(pc, { type: "answer", sdp }));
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
  earlyCandidates.delete(pc);
  pc.dispatchEvent(new Event("inkson-call-close"));
}

export function updateIceServers(pc, servers, relay) {
  const configuration = pc.getConfiguration();
  configuration.iceServers = JSON.parse(servers);
  configuration.iceTransportPolicy = relay ? "relay" : "all";
  pc.setConfiguration(configuration);
  pc.restartIce();
}
