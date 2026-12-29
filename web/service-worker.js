// A blind wakeup cannot authorize a banner, sound or display of provider data.
// Only a live client can apply the account's current notification rules.
self.addEventListener("push", event => {
  event.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true })
    .then(windows => {
      for (const client of windows) {
        if (client.url.startsWith(self.registration.scope)) client.postMessage("inkson-wakeup");
      }
    }));
});
