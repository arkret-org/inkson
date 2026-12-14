// Thin JS shim over the real livekit-client SDK for the Arkret web (wasm)
// SFU media path. Every function here drives a genuine `LivekitClient.Room`
// API; there are no stubs, no fabricated "connected" state, and no
// hard-coded participant data. When this runs in a browser with the
// livekit-client UMD loaded and a reachable LiveKit SFU, it performs a real
// SFU connection, real local publish, and real E2EE key injection.
//
// The Rust side (src/rtc_transport/web.rs) binds these through
// `#[wasm_bindgen(module = "/assets/livekit_shim.js")]`. Promise-returning
// functions are awaited from Rust via `wasm_bindgen_futures::JsFuture`.

// Vendored livekit-client UMD, wrapped as an ES module (assets/livekit_vendor.js,
// pinned 2.19.2). Importing it self-executes the UMD against `window`, which
// registers the global `window.LivekitClient`. This is a static, bundled import
// — wasm-bindgen pulls the wrapper into the build's snippet graph — so there is
// no runtime CDN fetch and the call surface works fully offline.
import "/assets/livekit_vendor.js";

// Handle registry: opaque string ids handed to Rust map to live Room objects
// plus their per-room key provider, so subsequent publish/mute/key/leave
// calls operate on the real Room instance.
const rooms = new Map();
let nextHandle = 1;

async function ensureLivekit() {
  if (typeof window !== "undefined" && window.LivekitClient && window.LivekitClient.Room) {
    return window.LivekitClient;
  }
  // The vendored module is imported statically above, so the global must be
  // present by the time any join is requested. If it is not, the build is
  // broken — fail closed rather than silently degrade.
  throw new Error("livekit_shim: vendored LivekitClient global unavailable");
}

// arkretLivekitJoin(connectUrl, token, opts) -> Promise<handle string>
//
// Constructs a real `LivekitClient.Room` (wiring a SenderKeyProvider so
// the MLS-derived frame key can be injected before/after connect) and calls
// the genuine `room.connect(connectUrl, token)`. Returns an opaque handle id.
export async function arkretLivekitJoin(connectUrl, token, opts) {
  const LK = await ensureLivekit();

  class SenderKeyProvider extends LK.BaseKeyProvider {
    async setSenderKey(identity, bytes, index) {
      const key = await crypto.subtle.importKey("raw", bytes, "HKDF", false, ["deriveBits", "deriveKey"]);
      this.onSetEncryptionKey(key, identity, index);
    }
  }
  const keyProvider = new SenderKeyProvider({ sharedKey: false, ratchetWindowSize: 0 });
  const worker = new Worker("/assets/vendor/livekit-client.e2ee.worker.js");
  const roomOptions = { adaptiveStream: true, dynacast: true, e2ee: { keyProvider, worker } };
  const room = new LK.Room(roomOptions);

  // Real connect to the SFU. Throws (rejects) on failure — Rust maps that to
  // a fail-closed transport error rather than a fake Connected state.
  try {
    await room.connect(connectUrl, token, {
      autoSubscribe: false,
      rtcConfig: { iceServers: opts.iceServers, iceTransportPolicy: opts.iceTransportPolicy },
    });
  } catch (error) {
    worker.terminate();
    throw error;
  }
  const handle = String(nextHandle++);
  const entry = { room, keyProvider, LK, worker, admitted: new Set(), elements: new Map() };
  const detach = (track) => {
    const element = entry.elements.get(track);
    if (element) {
      track.detach(element);
      element.remove();
      entry.elements.delete(track);
    }
  };
  room.on(LK.RoomEvent.TrackSubscribed, (track, publication, participant) => {
    if (!entry.admitted.has(participant.identity) || !publication.isEncrypted) {
      publication.setSubscribed(false);
      return;
    }
    const container = document.querySelector(".call-remote-media");
    if (!container || entry.elements.has(track)) return;
    const element = track.attach();
    element.autoplay = true;
    if (track.kind === "video") element.playsInline = true;
    container.append(element);
    entry.elements.set(track, element);
  });
  room.on(LK.RoomEvent.TrackUnsubscribed, detach);
  room.on(LK.RoomEvent.ParticipantDisconnected, (remote) => entry.admitted.delete(remote.identity));
  room.on(LK.RoomEvent.TrackPublished, (publication, participant) => {
    if (entry.admitted.has(participant.identity) && publication.isEncrypted) publication.setSubscribed(true);
  });
  rooms.set(handle, entry);
  return handle;
}

function lookup(handle) {
  const entry = rooms.get(String(handle));
  if (!entry) {
    throw new Error(`livekit_shim: unknown room handle ${handle}`);
  }
  return entry;
}

// arkretLivekitPublish(handle, {audio, video}) -> Promise<void>
//
// Drives the real localParticipant publish toggles.
export async function arkretLivekitPublish(handle, media) {
  const { room } = lookup(handle);
  const lp = room.localParticipant;
  if (media && typeof media.audio === "boolean") {
    await lp.setMicrophoneEnabled(media.audio);
  }
  if (media && typeof media.video === "boolean") {
    await lp.setCameraEnabled(media.video);
  }
  if (media && media.screen === true) {
    await lp.setScreenShareEnabled(true);
  } else if (media && media.screen === false) {
    await lp.setScreenShareEnabled(false);
  }
}

// arkretLivekitSetMuted(handle, kind, muted) -> Promise<void>
//
// `kind` is "audio" | "video" | "screen". Mute == disable the publish; the
// SDK stops sending that track. Uses the same real enable APIs inverted.
export async function arkretLivekitSetMuted(handle, kind, muted) {
  const { room } = lookup(handle);
  const lp = room.localParticipant;
  const enabled = !muted;
  if (kind === "audio") {
    await lp.setMicrophoneEnabled(enabled);
  } else if (kind === "video") {
    await lp.setCameraEnabled(enabled);
  } else if (kind === "screen") {
    await lp.setScreenShareEnabled(enabled);
  } else {
    throw new Error(`livekit_shim: unknown track kind ${kind}`);
  }
}

// arkretLivekitSetE2EEKey(handle, participantIdentity, keyBytes, keyIndex)
//   -> Promise<void>
//
// Injects a sender-bound MLS-exporter-derived 32-byte frame key into the real
// LiveKit E2EE key provider, keyed to `participantIdentity`, and enables E2EE
// on the room. `keyBytes` is a Uint8Array shared from wasm linear memory; copy
// it into a fresh buffer so the provider keeps an owned copy.
//
// SFrame frame keys are sender-bound (media-service-binding.md §8.1): the
// Context binds the sender's own (participant_id, device_id). Each sender
// derives its key from the shared MLS exporter, and every other member
// recomputes that same sender's key from the same exporter (same epoch) and
// installs it under that sender's identity here — which is how the receiver
// decrypts that sender's frames. `participantIdentity` is therefore ALWAYS
// passed (local identity for our own publish, the remote's identity for a
// recomputed remote key), never undefined.
export async function arkretLivekitSetE2EEKey(
  handle,
  participantIdentity,
  keyBytes,
  keyIndex,
) {
  const { room, keyProvider } = lookup(handle);
  const owned = new Uint8Array(keyBytes.length);
  owned.set(keyBytes);
  try {
    await keyProvider.setSenderKey(participantIdentity, owned, keyIndex >>> 0);
  } finally {
    owned.fill(0);
  }
  // Turn on frame encryption/decryption for this room.
  if (room.localParticipant.identity === participantIdentity) await room.setE2EEEnabled(true);
}

// arkretLivekitOnParticipant(handle, cb) -> void
//
// Subscribes to the real ParticipantConnected event and forwards the SFU
// participant identity string to the Rust callback, which cross-checks it
// against the effective ak.component.call.roster.v1 OR-Set (fail-closed on mismatch).
export function arkretLivekitOnParticipant(handle, cb) {
  const { room, LK } = lookup(handle);
  room.on(LK.RoomEvent.ParticipantConnected, (participant) => {
    try {
      cb(participant.identity);
    } catch (_e) {
      // Swallow callback errors so the SDK event loop is not broken; the
      // Rust side already logged/handled.
    }
  });
  // Surface participants already present at connect time too.
  for (const p of room.remoteParticipants.values()) {
    try {
      cb(p.identity);
    } catch (_e) {
      /* ignore */
    }
  }
}

// Only participants admitted by the current Arkret roster can be subscribed.
export function arkretLivekitAdmit(handle, identity) {
  const entry = lookup(handle);
  entry.admitted.add(identity);
  for (const publication of entry.room.remoteParticipants.get(identity)?.trackPublications.values() ?? []) {
    if (publication.isEncrypted) publication.setSubscribed(true);
  }
}

export function arkretLivekitReconcile(handle, identities, cb, refresh) {
  const entry = lookup(handle);
  const expected = new Set(identities);
  const changed = new Set(refresh);
  for (const identity of entry.admitted) {
    if (expected.has(identity) && !changed.has(identity)) continue;
    entry.admitted.delete(identity);
    for (const pub of entry.room.remoteParticipants.get(identity)?.trackPublications.values() ?? []) pub.setSubscribed(false);
  }
  for (const identity of expected) {
    if (entry.room.remoteParticipants.has(identity) && !entry.admitted.has(identity)) cb(identity);
  }
}

// arkretLivekitLeave(handle) -> Promise<void>
//
// Real room.disconnect() and registry cleanup.
export async function arkretLivekitLeave(handle) {
  const entry = rooms.get(String(handle));
  if (!entry) {
    return;
  }
  rooms.delete(String(handle));
  try {
    await entry.room.disconnect();
  } finally {
    for (const [track, element] of entry.elements) {
      track.detach(element);
      element.remove();
    }
    entry.worker.terminate();
  }
}

export async function arkretLivekitRefreshCredentials(handle, token, servers, relay) {
  const entry = rooms.get(String(handle));
  if (!entry?.room.engine?.pcManager) throw new Error("RTC session is closed");
  const engine = entry.room.engine;
  const config = { ...engine.rtcConfig, iceServers: JSON.parse(servers), iceTransportPolicy: relay ? "relay" : "all" };
  engine.rtcConfig = config;
  engine.client.onTokenRefresh(token);
  // Preserve LiveKit's insertable-streams and transport options on the live PCs.
  engine.pcManager.updateConfiguration(engine.makeRTCConfiguration(engine.latestJoinResponse), false);
  await engine.pcManager.triggerIceRestart();
}
