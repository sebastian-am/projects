// Unlocks pages with the secret part of the link. That part comes after the #, so it is never sent to the server.
const utf8 = (text) => new TextEncoder().encode(text);
const hex = (bytes) => Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, "0")).join("");
const LINK = /^#([\w-]{32})([^#]*)(?:#(.*))?$/;
let vault = null;
let current = { path: null };
let pictures = [];

async function openVault(token) {
  const secret = await crypto.subtle.importKey("raw", utf8(token), "HKDF", false, ["deriveBits"]);
  const derive = (use) => crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: utf8(use) }, secret, 256);
  const [folder, names, pages] = await Promise.all(["folder", "names", "pages"].map(derive));
  return {
    token,
    folder: hex(folder).slice(0, 32),
    names: await crypto.subtle.importKey("raw", names, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
    pages: await crypto.subtle.importKey("raw", pages, "AES-GCM", false, ["decrypt"]),
  };
}

// The page or picture at this path, or null if this link can't open it.
async function load(path) {
  const name = hex(await crypto.subtle.sign("HMAC", vault.names, utf8(path))).slice(0, 32);
  const reply = await fetch(`locked/${vault.folder}/${name}`);
  if (reply.status === 404) return null;
  if (!reply.ok) throw new Error(`The server answered ${reply.status}`);
  const data = new Uint8Array(await reply.arrayBuffer());
  const zipped = await crypto.subtle.decrypt({ name: "AES-GCM", iv: data.slice(0, 12), additionalData: utf8(path) }, vault.pages, data.slice(12));
  const bytes = new Uint8Array(await new Response(new Blob([zipped]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer());
  const end = bytes.indexOf(10);
  return { info: JSON.parse(new TextDecoder().decode(bytes.slice(0, end))), body: bytes.slice(end + 1) };
}

function readable(path) {
  try { return decodeURIComponent(path); } catch { return path; }
}

function message(title, text) {
  document.title = title;
  document.body.innerHTML = '<main><div class="narrow"><h1></h1><p></p></div></main>';
  document.querySelector("h1").textContent = title;
  document.querySelector("p").textContent = text;
}

function scrollToAnchor(anchor) {
  const target = anchor && document.getElementById(readable(anchor));
  if (target) target.scrollIntoView();
  else window.scrollTo(0, 0);
}

async function showPictures(page) {
  await Promise.all([...document.querySelectorAll("[data-image]")].map(async (image) => {
    const picture = await load(readable(image.dataset.image)).catch(() => null);
    if (!picture || page !== current) return;
    const address = URL.createObjectURL(new Blob([picture.body], { type: picture.info.type }));
    pictures.push(address);
    image.src = address;
  }));
}

async function show() {
  const [, token, rawPath, anchor] = location.hash.match(LINK) || [];
  if (!token) {
    current = { path: null };
    message("This page needs its full link", "Open it with the complete link from my resume, including everything after the # sign.");
    return;
  }
  const path = readable(rawPath);
  if (vault?.token === token && current.path === path) return scrollToAnchor(anchor);
  const page = current = { path };
  try {
    if (vault?.token !== token) vault = await openVault(token);
    const found = await load(path);
    if (page !== current) return;  // another page was opened while this one loaded
    if (!found) {
      message("This page isn't available", "The link may be mistyped, expired, or shut off. Ask the person who sent it for a new one.");
      return;
    }
    pictures.splice(0).forEach((address) => URL.revokeObjectURL(address));
    document.title = found.info.title;
    document.body.innerHTML = new TextDecoder().decode(found.body);
    for (const link of document.querySelectorAll("[data-go]")) link.href = `#${token}${link.dataset.go}`;
    for (const link of document.querySelectorAll('a[href^="#"]:not([data-go])')) link.href = `#${token}${rawPath}${link.getAttribute("href")}`;
    scrollToAnchor(anchor);
    showPictures(page);
  } catch (error) {
    if (page !== current) return;
    current = { path: null };
    console.error(error);
    message("This page couldn't load", "Check your connection, then reload the page. An old browser may also need an update.");
  }
}

window.addEventListener("hashchange", show);
show();
