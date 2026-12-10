const form = document.querySelector("#unlock-form");
const input = document.querySelector("#password");
const message = document.querySelector("#message");
const unlock = document.querySelector("#unlock");

function fromBase64(value) {
  return Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
}

function fromBase64Url(value) {
  const padded = value.replaceAll("-", "+").replaceAll("_", "/") + "===".slice((value.length + 3) % 4);
  return fromBase64(padded);
}

function toBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

async function deriveKey(secret, password, config) {
  const material = new TextEncoder().encode(`${secret}:${password}`);
  const baseKey = await crypto.subtle.importKey("raw", material, "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: fromBase64(config.salt), iterations: config.iterations },
    baseKey,
    { name: "AES-GCM", length: 256 },
    true,
    ["decrypt"],
  );
}

async function decryptWithKey(key, config) {
  const encrypted = new Uint8Array(await fetch(`${config.encrypted}?v=${config.version}`, { cache: "no-store" }).then((res) => res.arrayBuffer()));
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromBase64(config.iv), tagLength: 128 },
    key,
    encrypted,
  );
  return new Uint8Array(plaintext);
}

async function launch(bytes, config) {
  const css = document.createElement("link");
  css.rel = "stylesheet";
  css.href = config.css;
  document.head.append(css);
  unlock.remove();
  const moduleUrl = URL.createObjectURL(new Blob([bytes], { type: "text/javascript" }));
  await import(moduleUrl);
  URL.revokeObjectURL(moduleUrl);
}

async function unlockWithPassword(password) {
  const config = await fetch("./config.json", { cache: "no-store" }).then((res) => res.json());
  const secret = new URLSearchParams(location.hash.slice(1)).get("k");
  if (!secret) throw new Error("MISSING_LINK_KEY");
  const key = await deriveKey(secret, password, config);
  const bytes = await decryptWithKey(key, config);
  const rawKey = new Uint8Array(await crypto.subtle.exportKey("raw", key));
  localStorage.setItem(`anxin-key-${config.version}`, JSON.stringify({ key: toBase64(rawKey), expires: Date.now() + 30 * 86400000 }));
  await launch(bytes, config);
}

async function trySavedKey() {
  const config = await fetch("./config.json", { cache: "no-store" }).then((res) => res.json());
  const savedText = localStorage.getItem(`anxin-key-${config.version}`);
  if (!savedText) return false;
  const saved = JSON.parse(savedText);
  if (!saved.key || saved.expires < Date.now()) return false;
  const key = await crypto.subtle.importKey("raw", fromBase64(saved.key), "AES-GCM", false, ["decrypt"]);
  const bytes = await decryptWithKey(key, config);
  await launch(bytes, config);
  return true;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = form.querySelector("button");
  button.disabled = true;
  button.textContent = "正在解锁…";
  message.className = "";
  try {
    await unlockWithPassword(input.value);
  } catch (error) {
    message.className = "error";
    message.textContent = error?.message === "MISSING_LINK_KEY"
      ? "这个链接不完整，请从微信中重新打开家人发送的完整链接。"
      : "密码不正确，或链接已经不完整，请重新输入。";
    button.disabled = false;
    button.textContent = "解锁健康档案";
    input.select();
  }
});

trySavedKey().catch(() => {});
