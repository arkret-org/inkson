// Relay the description first; the controller sends subsequent trickle ICE candidates.
export async function localDescription(pc, remoteOffer) {
  if (remoteOffer != null) {
    await pc.setRemoteDescription({ type: "offer", sdp: remoteOffer });
  }
  await pc.setLocalDescription(remoteOffer == null ? await pc.createOffer() : await pc.createAnswer());
  return pc.localDescription.sdp;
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
