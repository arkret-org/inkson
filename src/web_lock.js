// ifAvailable cannot be combined with the Web Locks signal option.
// A second local acquisition must observe the browser's release, not just
// the synchronous abort event. Never wait for a different live owner.
const releasing = new Map();

export async function tryWebLock(name, signal, timeout = 1000) {
  if (!globalThis.navigator?.locks) throw new Error("Web Locks API is required");
  let expired = false;
  let timer;
  try {
    const deadline = new Promise((_, reject) => {
      timer = setTimeout(() => {
        expired = true;
        reject(new Error("Web Lock acquisition timed out"));
      }, timeout);
    });
    const acquire = async () => {
      if (releasing.has(name)) await releasing.get(name);
      if (expired || signal.aborted) return false;
      return new Promise((resolve, reject) => {
        const holding = navigator.locks.request(name, {mode: "exclusive", ifAvailable: true}, lock => {
          if (!lock || expired || signal.aborted) return;
          resolve(true);
          return new Promise(release => signal.addEventListener("abort", () => {
            releasing.set(name, holding);
            release();
          }, {once: true}));
        });
        holding.then(() => {
          if (releasing.get(name) === holding) releasing.delete(name);
          resolve(false);
        }, reject);
      });
    };
    return await Promise.race([deadline, acquire()]);
  } finally {
    clearTimeout(timer);
  }
}
