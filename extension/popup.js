const BASE = "http://127.0.0.1:47821";
const $ = (id) => document.getElementById(id);

async function post(path, body = {}) {
  const r = await fetch(BASE + path, { method: "POST", body: JSON.stringify(body) });
  if (r.status === 401) throw new Error("Wrong secret");
  if (!r.ok) throw new Error(`Daemon refused (${r.status})`);
  return r.json();
}

async function sign(message) {
  const { secret } = await chrome.storage.local.get("secret");
  if (!secret) throw new Error("Set the secret first");
  const bytes = Uint8Array.from(secret.match(/../g), (h) => parseInt(h, 16));
  const key = await crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
  return Array.from(new Uint8Array(mac), (b) => b.toString(16).padStart(2, "0")).join("");
}

function show({ remaining }) {
  const m = Math.floor(remaining / 60), s = String(remaining % 60).padStart(2, "0");
  $("state").textContent = remaining ? `Unlocked ${m}:${s}` : "Locked";
  $("state").classList.toggle("open", remaining > 0);
}

const fail = (e) => {
  $("state").textContent = e instanceof TypeError ? "Daemon not running" : e.message;
  $("state").classList.remove("open");
};

async function act(action) {
  const { nonce } = await post("/challenge");
  const mac = await sign(`${action}|${nonce}|chrome-extension://${chrome.runtime.id}`);
  show(await post(`/${action}`, { nonce, mac }));
}

let holdUntil = 0; // keeps an error message on screen
const run = (action) => act(action).catch((e) => { holdUntil = Date.now() + 4000; fail(e); });
const refresh = () => Date.now() > holdUntil && post("/status").then(show).catch(fail);

$("unlock").onclick = () => run("unlock");
$("lock").onclick = () => run("lock");
$("save").onclick = async () => {
  const secret = $("secret").value.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(secret)) return fail(new Error("Secret must be 64 hex characters"));
  await chrome.storage.local.set({ secret });
  $("secret").value = "";
  holdUntil = 0;
  refresh();
};
refresh();
setInterval(refresh, 1000);
