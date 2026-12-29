// Only subscribe the worker shipped with this deployment, even on a deep link.
export async function subscribeWebPush(path, key) {
  if (!(key instanceof Uint8Array) || key.length !== 65 || key[0] !== 4) {
    throw new Error("Invalid application server key");
  }
  if (Notification.permission === "denied") return null;
  const ready = await activatePushWorker(path);
  const subscription = await ready.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
  const data = subscription.toJSON();
  if (!data.endpoint || !data.keys?.p256dh || !data.keys.auth) throw new Error("Incomplete subscription");
  return JSON.stringify(data);
}

export async function activatePushWorker(path) {
  const bootstrap = document.getElementById("inkson-bootstrap");
  if (!bootstrap?.src) throw new Error("Missing application bootstrap");
  const scope = new URL(".", bootstrap.src);
  const worker = new URL(path, scope);
  if (scope.origin !== location.origin || !location.href.startsWith(scope.href) ||
      worker.href !== new URL("service-worker.js", scope).href) {
    throw new Error("Unexpected service worker location");
  }
  let timeout;
  const activation = (async () => {
    const registration = await navigator.serviceWorker.register(worker.href, { scope: scope.href });
    const ready = await navigator.serviceWorker.ready;
    if (registration.scope !== scope.href || ready.scope !== scope.href ||
        ready.active?.scriptURL !== worker.href) throw new Error("Wrong active worker");
    return ready;
  })();
  const deadline = new Promise((_, reject) => {
    timeout = setTimeout(() => reject(new Error("Worker activation timed out")), 15000);
  });
  return Promise.race([activation, deadline]).finally(() => clearTimeout(timeout));
}
