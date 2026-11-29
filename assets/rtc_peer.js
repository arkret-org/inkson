// Relay the description first; the controller sends subsequent trickle ICE candidates.
export async function localDescription(pc, remoteOffer) {
  if (remoteOffer != null) {
    await pc.setRemoteDescription({ type: "offer", sdp: remoteOffer });
  }
  await pc.setLocalDescription(remoteOffer == null ? await pc.createOffer() : await pc.createAnswer());
  return pc.localDescription.sdp;
}
