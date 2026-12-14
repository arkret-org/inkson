const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '../../assets/livekit_desktop_driver.js'), 'utf8');
const sdk = { exports: {} };
vm.runInThisContext('(function(module, exports){' + fs.readFileSync(path.join(__dirname, '../../assets/vendor/livekit-client.umd.min.js'), 'utf8') + '\n})')(sdk, sdk.exports);
const tick = () => new Promise(resolve => setImmediate(resolve));
async function scenario({ rejectConnect = false, rejectKey = false, shareDocument } = {}) {
  const events = [], calls = [], handlers = new Map(), attached = [];
  let room;
  class Provider extends sdk.exports.BaseKeyProvider {
    onSetEncryptionKey(key, identity, index) {
      calls.push(['key', identity, index]);
      if (rejectKey) throw new Error('private failure');
      super.onSetEncryptionKey(key, identity, index);
    }
  }
  class Room {
    constructor(options) {
      room = this;
      assert.ok(options.e2ee.keyProvider instanceof Provider);
      this.provider = options.e2ee.keyProvider;
      assert.equal(this.provider.getOptions().sharedKey, false);
      this.remoteParticipants = new Map([['verified', { identity: 'verified-sender' }]]);
      this.localParticipant = {
        setMicrophoneEnabled: async value => calls.push(['audio', value]),
        setCameraEnabled: async value => calls.push(['video', value]),
        setScreenShareEnabled: async value => calls.push(['screen', value]),
      };
    }
    on(kind, callback) { handlers.set(kind, callback); }
    async connect(url, token, options) {
      assert.equal(options.autoSubscribe, false);
      calls.push(['connect', url, token]);
      if (rejectConnect) throw new Error('private token diagnostic');
    }
    async setE2EEEnabled(value) { calls.push(['e2ee', value]); }
    async disconnect() { calls.push(['disconnect']); }
  }
  const window = {
    isSecureContext: true,
    LivekitClient: { Room, BaseKeyProvider: Provider, RoomEvent: { ParticipantConnected: 'participant', Disconnected: 'disconnected', TrackSubscribed: 'track', TrackUnsubscribed: 'untrack', TrackPublished: 'published', ParticipantDisconnected: 'departed' } },
    ipc: { postMessage: value => events.push(JSON.parse(value)) },
  };
  vm.runInNewContext(source, { window, document: shareDocument ?? { getElementById: id => id === 'remote-media' ? { appendChild: value => attached.push(value) } : null }, Uint8Array, crypto: require('node:crypto').webcrypto, Worker: class {
    constructor(url) { assert.equal(url, '/e2ee.worker.js'); }
    terminate() {}
  } });
  assert.deepEqual(events, [{ event: 'ready' }]);
  window.__inksonMediaReceive({ cmd: 'init', config: { connectUrl: 'wss://media.example/', backendToken: 'private-token', audio: true, video: true, localIdentity: 'local-sender', frameKey: Array(32).fill(7) } });
  await tick(); await tick();
  return { events, calls, room, handlers, attached, command: value => window.__inksonMediaReceive(value) };
}
(async () => {
  const failed = await scenario({ rejectConnect: true });
  assert.ok(failed.events.some(value => value.event === 'failed'));
  assert.ok(!failed.events.some(value => value.event === 'connected'));
  assert.ok(!JSON.stringify(failed.events).includes('private'));
  const keyFailure = await scenario({ rejectKey: true });
  assert.ok(!keyFailure.events.some(value => value.event === 'connected'));
  assert.ok(!keyFailure.calls.some(value => value[0] === 'audio' || value[0] === 'video'));
  assert.ok(keyFailure.calls.some(value => value[0] === 'disconnect'));
  const shareButton = { hidden: true, addEventListener() {}, focus() { shareDocument.activeElement = this; } };
  const leaveButton = { addEventListener() {} };
  const shareDocument = {
    body: {}, activeElement: leaveButton, hasFocus: () => true,
    getElementById: id => id === 'share-screen' ? shareButton : id === 'leave-media' ? leaveButton : null,
  };
  const fallback = await scenario({ shareDocument });
  fallback.room.localParticipant.setScreenShareEnabled = async () => { throw new Error('gesture required'); };
  fallback.command({ cmd: 'set_screen', enabled: true });
  await tick();
  assert.equal(shareButton.hidden, false);
  assert.equal(shareDocument.activeElement, leaveButton);
  shareDocument.activeElement = shareDocument.body;
  fallback.command({ cmd: 'set_screen', enabled: true });
  await tick();
  assert.equal(shareDocument.activeElement, shareButton);
  fallback.command({ cmd: 'leave' });
  const success = await scenario();
  const position = kind => success.calls.findIndex(value => value[0] === kind);
  assert.ok(position('connect') < position('key'));
  assert.ok(position('key') < position('e2ee'));
  assert.ok(position('e2ee') < position('audio'));
  assert.ok(position('e2ee') < position('video'));
  assert.deepEqual(success.calls.find(value => value[0] === 'key').slice(1, 3), ['local-sender', 0]);
  assert.ok(success.events.some(value => value.event === 'participant' && value.identity === 'verified-sender'));
  assert.ok(success.events.some(value => value.event === 'connected'));
  const subscriptions = [];
  const publication = {
    isEncrypted: true, isSubscribed: false,
    setSubscribed(value) { this.isSubscribed = value; subscriptions.push(value); },
  };
  const identity = 'remote-sender';
  const remote = { identity, trackPublications: new Map([['mic', publication]]) };
  success.room.remoteParticipants.set(identity, remote);
  const track = { attach: () => ({ identity, remove() {} }), detach() {} };
  success.handlers.get('track')(track, publication, remote);
  assert.deepEqual(success.attached, []);
  success.command({ cmd: 'set_e2ee_key', identity: 'remote-sender', key: Array(32).fill(9), keyIndex: 3 });
  success.command({ cmd: 'set_muted', kind: 'audio', muted: true });
  success.command({ cmd: 'set_screen', enabled: true });
  await tick(); await tick();
  assert.ok(success.calls.some(value => value[0] === 'key' && value[1] === 'remote-sender' && value[2] === 3));
  assert.ok(success.calls.some(value => value[0] === 'audio' && value[1] === false));
  assert.ok(success.calls.some(value => value[0] === 'screen' && value[1] === true));
  assert.deepEqual(success.room.provider.getKeys().map(k => [k.participantIdentity, k.keyIndex]),
    [['local-sender', 0], [identity, 3]]);
  success.handlers.get('track')(track, { isEncrypted: false, setSubscribed: value => assert.equal(value, false) }, remote);
  assert.deepEqual(success.attached, []);
  success.handlers.get('track')(track, publication, remote);
  assert.equal(success.attached.length, 1);
  assert.deepEqual(subscriptions, [false, true]);
  subscriptions.length = 0;
  for (const refresh of [[], [identity]]) {
    if (!refresh.length) success.command({ cmd: 'reconcile_roster', expected: [] });
    success.command({ cmd: 'reconcile_roster', expected: [identity], refresh });
    await tick();
    assert.equal(publication.isSubscribed, false);
    assert.deepEqual(success.events.at(-1), { event: 'participant', identity });
    success.command({ cmd: 'set_e2ee_key', identity, key: Array(32).fill(4), keyIndex: 4 });
    await tick();
    assert.equal(publication.isSubscribed, true);
  }
  assert.deepEqual(subscriptions, [false, true, false, true]);
  success.command({ cmd: 'leave' });
  await tick(); await tick();
  assert.ok(success.calls.some(value => value[0] === 'disconnect'));
  assert.ok(success.events.some(value => value.event === 'left'));
  console.log('Native driver connection, sender-key ordering, controls, failure, and leave checks passed.');
})().catch(error => { console.error(error); process.exitCode = 1; });
