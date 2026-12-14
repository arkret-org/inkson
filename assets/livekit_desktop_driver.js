// The dedicated native media process owns this offline SDK page and private IPC.
(async () => {
  const maximum = 64 * 1024;
  const queue = [];
  const waiting = [];
  let closed = false;
  const send = (event) => {
    const value = JSON.stringify(event);
    if (value.length <= maximum) window.ipc.postMessage(value);
  };
  const receive = () => queue.length
    ? Promise.resolve(queue.shift())
    : new Promise((resolve) => waiting.push(resolve));
  window.__inksonMediaReceive = (command) => {
    if (closed || !command || typeof command !== "object") return;
    if (waiting.length) waiting.shift()(command);
    else if (queue.length < 64) queue.push(command);
    else { send({ event: "failed", reason: "command_capacity" }); closed = true; }
  };
  send({ event: "ready" });
  const initial = await receive();
  if (initial.cmd !== "init") { send({ event: "failed", reason: "initialization" }); return; }
  const config = initial.config;
  const LK = window.LivekitClient;
  if (!LK || !LK.Room || !window.isSecureContext || !Array.isArray(config.frameKey) || config.frameKey.length !== 32) {
    send({ event: "failed", reason: "media_environment" }); return;
  }
  const fail = (reason) => send({ event: "failed", reason });
  class SenderKeyProvider extends LK.BaseKeyProvider {
    async setKey(bytes, identity, index) {
      try {
        const key = await crypto.subtle.importKey("raw", bytes, "HKDF", false, ["deriveBits", "deriveKey"]);
        this.onSetEncryptionKey(key, identity, index);
      } finally { bytes.fill(0); }
    }
  }
  const provider = new SenderKeyProvider({ sharedKey: false, ratchetWindowSize: 0 });
  const worker = new Worker("/e2ee.worker.js");
  const room = new LK.Room({ adaptiveStream: true, dynacast: true,
    e2ee: { keyProvider: provider, worker } });
  const admitted = new Set();
  const elements = new Map();
  const detach = (track) => {
    const element = elements.get(track);
    if (!element) return;
    track.detach(element);
    element.remove();
    elements.delete(track);
  };
  const revoke = (identity) => {
    admitted.delete(identity);
    const remote = room.remoteParticipants.get(identity);
    for (const pub of remote?.trackPublications.values() ?? []) {
      if (pub.track) detach(pub.track);
      pub.setSubscribed(false);
    }
  };
  room.on(LK.RoomEvent.TrackSubscribed, (track, publication, remote) => {
    if (!admitted.has(remote?.identity) || !publication.isEncrypted) {
      publication.setSubscribed(false);
      return;
    }
    const surface = document.getElementById("remote-media");
    if (!surface || elements.has(track)) return;
    const element = track.attach();
    element.autoplay = true;
    element.playsInline = true;
    surface.appendChild(element);
    elements.set(track, element);
  });
  room.on(LK.RoomEvent.TrackUnsubscribed, detach);
  room.on(LK.RoomEvent.TrackPublished, (pub, remote) => {
    if (admitted.has(remote.identity) && pub.isEncrypted) pub.setSubscribed(true);
  });
  room.on(LK.RoomEvent.ParticipantDisconnected, (remote) => admitted.delete(remote.identity));
  const participant = (value) => {
    if (typeof value.identity === "string") send({ event: "participant", identity: value.identity });
  };
  room.on(LK.RoomEvent.ParticipantConnected, participant);
  let leaving = false;
  const leave = async () => {
    if (leaving) return;
    leaving = true;
    await room.disconnect().catch(() => {});
    worker.terminate();
    closed = true;
    config.frameKey.fill(0);
    config.backendToken = "";
    send({ event: "left" });
  };
  room.on(LK.RoomEvent.Disconnected, () => {
    if (!leaving) { worker.terminate(); closed = true; send({ event: "left" }); }
  });
  try {
    await room.connect(config.connectUrl, config.backendToken, { autoSubscribe: false });
    config.backendToken = "";
  } catch (_) { worker.terminate(); fail("connect"); return; }
  try {
    const owned = new Uint8Array(config.frameKey);
    await provider.setKey(owned, config.localIdentity, (config.keyIndex || 0) >>> 0);
    owned.fill(0); config.frameKey.fill(0);
    await room.setE2EEEnabled(true);
  } catch (_) { fail("sender_key"); await leave(); return; }
  try {
    if (config.audio) await room.localParticipant.setMicrophoneEnabled(true);
    if (config.video) await room.localParticipant.setCameraEnabled(true);
  } catch (_) { fail("capture"); }
  for (const remote of room.remoteParticipants.values()) participant(remote);
  send({ event: "connected" });
  const share = document.getElementById("share-screen");
  if (share) share.addEventListener("click", async () => {
    try {
      const enabled = !room.localParticipant.isScreenShareEnabled;
      await room.localParticipant.setScreenShareEnabled(enabled);
      share.textContent = enabled ? "Stop screen sharing" : "Share screen";
    } catch (_) { fail("screen_permission"); }
  });
  const leaveButton = document.getElementById("leave-media");
  if (leaveButton) leaveButton.addEventListener("click", leave);
  while (!closed) {
    const command = await receive();
    try {
      const local = room.localParticipant;
      switch (command.cmd) {
        case "set_e2ee_key": {
          if (!Array.isArray(command.key) || command.key.length !== 32) throw new Error("key");
          const owned = new Uint8Array(command.key);
          command.key.fill(0);
          await provider.setKey(owned, command.identity, command.keyIndex >>> 0);
          if (command.identity === config.localIdentity) break;
          const remote = room.remoteParticipants.get(command.identity);
          if (!remote) break;
          admitted.add(command.identity);
          for (const pub of remote.trackPublications.values()) {
            if (pub.isEncrypted) pub.setSubscribed(true);
          }
          break;
        }
        case "reconcile_roster": {
          const expected = new Set(command.expected);
          const refresh = new Set(command.refresh);
          for (const identity of admitted) {
            if (!expected.has(identity) || refresh.has(identity)) revoke(identity);
          }
          for (const identity of expected) {
            if (room.remoteParticipants.has(identity) && !admitted.has(identity)) {
              participant({ identity });
            }
          }
          break;
        }
        case "publish":
          if (typeof command.audio === "boolean") await local.setMicrophoneEnabled(command.audio);
          if (typeof command.video === "boolean") await local.setCameraEnabled(command.video);
          break;
        case "set_muted":
          if (command.kind === "audio") await local.setMicrophoneEnabled(!command.muted);
          else if (command.kind === "video") await local.setCameraEnabled(!command.muted);
          else if (command.kind === "screen") await local.setScreenShareEnabled(!command.muted);
          break;
        case "set_screen":
          try { await local.setScreenShareEnabled(command.enabled); }
          catch (_) {
            // Capture requires a real gesture on engines that do not transfer native activation.
            if (share && command.enabled) {
              share.hidden = false;
              if (document.hasFocus() && document.activeElement === document.body) share.focus();
            } else fail("screen_permission");
          }
          break;
        case "leave": await leave(); break;
        default: break;
      }
    } catch (_) {
      fail("control");
      if (command.cmd === "set_e2ee_key" || command.cmd === "reconcile_roster") await leave();
    }
  }
})().catch(() => {
  try { window.ipc.postMessage(JSON.stringify({ event: "failed", reason: "driver" })); } catch (_) {}
});
