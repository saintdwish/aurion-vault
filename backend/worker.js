const CAPACITY = 10 * 1024 ** 3;
const SESSION_SECONDS = 30 * 24 * 60 * 60;
const PBKDF2_ITERATIONS = 100000;
const CHUNK_SIZE = 20 * 1024 * 1024;
const COOKIE = "__Host-aurion_session";

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers }
  });

const b64url = (bytes) => {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
};
const randomToken = (n = 32) => b64url(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async (s) => b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
const equal = (a, b) => {
  const x = new TextEncoder().encode(String(a)), y = new TextEncoder().encode(String(b));
  if (x.length !== y.length) return false;
  let d = 0; for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i];
  return d === 0;
};
const cookieValue = (request, name) => {
  const raw = request.headers.get("Cookie") || "";
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i > -1 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return "";
};
const cookie = (value, maxAge = SESSION_SECONDS) =>
  `${COOKIE}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
const clearCookie = () => `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;

async function derivePin(pin, salt, pepper) {
  const material = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(`${pin}:${pepper}`), "PBKDF2", false, ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS }, material, 256
  );
  return b64url(bits);
}
function validPin(pin) { return typeof pin === "string" && /^\d{6,12}$/.test(pin); }
function cleanKey(value, allowEmpty = false) {
  if (typeof value !== "string" || (!allowEmpty && !value)) throw new Error("INVALID_PATH");
  if (value.length > 900 || value.startsWith("/") || value.includes("\\") || /[\u0000-\u001f\u007f]/.test(value)) throw new Error("INVALID_PATH");
  const parts = value.replace(/\/$/, "").split("/");
  if (parts.some(p => p === "." || p === ".." || p === "")) {
    if (!(allowEmpty && value === "")) throw new Error("INVALID_PATH");
  }
  if (parts[0] === "_trash" || parts[0] === "_uploads") throw new Error("RESERVED_PATH");
  return value;
}
function safeName(name) {
  if (typeof name !== "string") throw new Error("INVALID_NAME");
  const n = name.trim();
  if (!n || n.length > 180 || n === "." || n === ".." || /[\/\\\u0000-\u001f\u007f]/.test(n)) throw new Error("INVALID_NAME");
  return n;
}
async function allObjects(bucket, prefix = "") {
  const out = [];
  let cursor;
  do {
    const page = await bucket.list({ prefix, cursor, limit: 1000 });
    out.push(...page.objects);
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor);
  return out;
}
async function usedBytes(bucket) {
  const objects = await allObjects(bucket);
  return objects.reduce((sum, o) => sum + (o.size || 0), 0);
}
const getFavs = async (env) => JSON.parse(await env.AUTH_KV.get("favorites") || "[]");
async function requireSession(request, env) {
  const token = cookieValue(request, COOKIE);
  if (!token) return null;
  const hash = await sha256(token);
  const raw = await env.AUTH_KV.get(`session:${hash}`);
  if (!raw) return null;
  const session = JSON.parse(raw);
  const ownerRaw = await env.AUTH_KV.get("auth:owner");
  if (!ownerRaw) return null;
  const owner = JSON.parse(ownerRaw);
  if (session.generation !== owner.generation) return null;
  return { hash, session, owner };
}
async function guard(env, action, payload = {}) {
  const id = env.AUTH_LIMITER.idFromName("aurion-vault-global");
  const stub = env.AUTH_LIMITER.get(id);
  const res = await stub.fetch("https://guard/" + action, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload)
  });
  return res.json();
}
async function copyObject(bucket, sourceKey, destKey, metadata = {}) {
  const obj = await bucket.get(sourceKey);
  if (!obj) throw new Error("NOT_FOUND");
  await bucket.put(destKey, obj.body, {
    httpMetadata: obj.httpMetadata,
    customMetadata: { ...(obj.customMetadata || {}), ...metadata }
  });
}
function originAllowed(request, env) {
  const origin = request.headers.get("Origin");
  return !origin || origin === env.APP_ORIGIN;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    if (!originAllowed(request, env)) return json({ error: "ORIGIN_NOT_ALLOWED" }, 403);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: {
      "Access-Control-Allow-Origin": env.APP_ORIGIN || "null",
      "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, X-File-Name, X-Folder, X-Upload-Id, X-Part-Number",
      "Access-Control-Allow-Credentials": "true",
      "Vary": "Origin"
    }});

    try {
      if (path === "/api/auth/session" && request.method === "GET") {
        const auth = await requireSession(request, env);
        return json({ authenticated: !!auth, setupRequired: !(await env.AUTH_KV.get("auth:owner")) });
      }

      if (path === "/api/auth/setup" && request.method === "POST") {
        if (await env.AUTH_KV.get("auth:owner")) return json({ error: "ALREADY_INITIALIZED" }, 409);
        const body = await request.json();
        if (!env.SETUP_KEY || !equal(body.setupKey || "", env.SETUP_KEY)) return json({ error: "INVALID_SETUP_KEY" }, 403);
        if (!validPin(body.pin)) return json({ error: "PIN_MUST_BE_6_TO_12_DIGITS" }, 400);
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const hash = await derivePin(body.pin, salt, env.PIN_PEPPER);
        const owner = { salt: b64url(salt), hash, generation: 1, createdAt: Date.now() };
        await env.AUTH_KV.put("auth:owner", JSON.stringify(owner));
        const token = randomToken();
        const tokenHash = await sha256(token);
        await env.AUTH_KV.put(`session:${tokenHash}`, JSON.stringify({ generation: 1, createdAt: Date.now() }), { expirationTtl: SESSION_SECONDS });
        return json({ success: true }, 200, { "Set-Cookie": cookie(token) });
      }

      if (path === "/api/auth/login" && request.method === "POST") {
        const attempt = await guard(env, "check");
        if (!attempt.allowed) return json({ error: "TOO_MANY_ATTEMPTS", retryAfter: attempt.retryAfter }, 429);
        const ownerRaw = await env.AUTH_KV.get("auth:owner");
        if (!ownerRaw) return json({ error: "SETUP_REQUIRED" }, 409);
        const body = await request.json();
        if (!validPin(body.pin)) {
          await guard(env, "failure");
          return json({ error: "INVALID_PIN" }, 401);
        }
        const owner = JSON.parse(ownerRaw);
        const actual = await derivePin(body.pin, Uint8Array.from(atob(owner.salt.replace(/-/g, "+").replace(/_/g, "/") + "==".slice((owner.salt.length + 2) % 4)), c => c.charCodeAt(0)), env.PIN_PEPPER);
        if (!equal(actual, owner.hash)) {
          const state = await guard(env, "failure");
          return json({ error: "INVALID_PIN", retryAfter: state.retryAfter || 0 }, 401);
        }
        await guard(env, "success");
        const token = randomToken();
        const tokenHash = await sha256(token);
        await env.AUTH_KV.put(`session:${tokenHash}`, JSON.stringify({ generation: owner.generation, createdAt: Date.now() }), { expirationTtl: SESSION_SECONDS });
        return json({ success: true }, 200, { "Set-Cookie": cookie(token) });
      }

      if (path === "/api/auth/logout" && request.method === "POST") {
        const token = cookieValue(request, COOKIE);
        if (token) await env.AUTH_KV.delete(`session:${await sha256(token)}`);
        return json({ success: true }, 200, { "Set-Cookie": clearCookie() });
      }

      const auth = await requireSession(request, env);
      if (path === "/api/auth/change-pin" && request.method === "POST") {
        if (!auth) return json({ error: "UNAUTHORIZED" }, 401);
        const body = await request.json();
        if (!validPin(body.newPin)) return json({ error: "PIN_MUST_BE_6_TO_12_DIGITS" }, 400);
        const old = await derivePin(body.currentPin || "", Uint8Array.from(atob(auth.owner.salt.replace(/-/g, "+").replace(/_/g, "/") + "==".slice((auth.owner.salt.length + 2) % 4)), c => c.charCodeAt(0)), env.PIN_PEPPER);
        if (!equal(old, auth.owner.hash)) return json({ error: "INVALID_PIN" }, 401);
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const hash = await derivePin(body.newPin, salt, env.PIN_PEPPER);
        const owner = { ...auth.owner, salt: b64url(salt), hash, generation: auth.owner.generation + 1, changedAt: Date.now() };
        await env.AUTH_KV.put("auth:owner", JSON.stringify(owner));
        return json({ success: true }, 200, { "Set-Cookie": clearCookie() });
      }

      if (!auth) return json({ error: "UNAUTHORIZED" }, 401);

      if (path === "/api/list" && request.method === "GET") {
        const prefix = cleanKey(url.searchParams.get("prefix") || "", true);
        const page = await env.MY_BUCKET.list({ prefix, delimiter: "/", limit: 1000 });
        const files = page.objects
          .filter(o => o.key !== prefix && !o.key.endsWith("/") && !o.key.startsWith("_trash/"))
          .map(o => ({ key: o.key, name: o.key.slice(prefix.length), size: o.size, uploaded: o.uploaded }));
        const favs = await getFavs(env);
        files.forEach(f => f.fav = favs.includes(f.key));
        const folders = (page.delimitedPrefixes || []).filter(p => !p.startsWith("_trash/"));
        return json({ files, folders, truncated: page.truncated, cursor: page.cursor || null });
      }

      if (path === "/api/files" && request.method === "GET") {
        const favs = await getFavs(env);
        let files = (await allObjects(env.MY_BUCKET))
          .filter(o => !o.key.endsWith("/") && !o.key.startsWith("_trash/"))
          .map(o => ({ key: o.key, name: o.key.split("/").pop(), size: o.size, uploaded: o.uploaded, fav: favs.includes(o.key) }));
        if (url.searchParams.get("view") === "favorites") files = files.filter(f => f.fav);
        else files = files.sort((a, b) => b.uploaded - a.uploaded).slice(0, 50);
        return json({ files, folders: [] });
      }

      if (path === "/api/favorite" && request.method === "POST") {
        const key = cleanKey((await request.json()).key);
        const favs = await getFavs(env);
        await env.AUTH_KV.put("favorites", JSON.stringify(favs.includes(key) ? favs.filter(k => k !== key) : [...favs, key]));
        return json({ success: true });
      }

      if (path === "/api/storage" && request.method === "GET") {
        const used = await usedBytes(env.MY_BUCKET);
        return json({ used, capacity: CAPACITY, percent: used / CAPACITY * 100, remaining: Math.max(0, CAPACITY - used) });
      }

      if (path === "/api/create-folder" && request.method === "POST") {
        const body = await request.json();
        const prefix = cleanKey(body.currentPath || "", true);
        const name = safeName(body.folderName);
        const key = `${prefix}${name}/`;
        if (await env.MY_BUCKET.head(key)) return json({ error: "ALREADY_EXISTS" }, 409);
        await env.MY_BUCKET.put(key, new Uint8Array(0), { customMetadata: { kind: "folder" } });
        return json({ success: true, key });
      }

      if (path === "/api/upload/start" && request.method === "POST") {
        const body = await request.json();
        const name = safeName(body.name);
        const prefix = cleanKey(body.folder || "", true);
        const size = Number(body.size);
        if (!Number.isSafeInteger(size) || size < 0) return json({ error: "INVALID_SIZE" }, 400);
        const used = await usedBytes(env.MY_BUCKET);
        if (used + size > CAPACITY) return json({ error: "STORAGE_LIMIT", used, capacity: CAPACITY }, 413);
        const reservation = await guard(env, "reserve", { size, used, capacity: CAPACITY });
        if (!reservation.allowed) return json({ error: "STORAGE_LIMIT" }, 413);
        const key = `${prefix}${name}`;
        if (await env.MY_BUCKET.head(key)) {
          await guard(env, "release", { size });
          return json({ error: "FILE_EXISTS" }, 409);
        }
        const upload = await env.MY_BUCKET.createMultipartUpload(key, { httpMetadata: { contentType: body.type || "application/octet-stream" } });
        const uploadId = randomToken(18);
        await env.AUTH_KV.put(`upload:${uploadId}`, JSON.stringify({ key, r2UploadId: upload.uploadId, size, type: body.type || "application/octet-stream" }), { expirationTtl: 3600 });
        return json({ uploadId, chunkSize: CHUNK_SIZE });
      }

      if (path === "/api/upload/part" && request.method === "PUT") {
        const id = request.headers.get("X-Upload-Id") || "";
        const partNumber = Number(request.headers.get("X-Part-Number"));
        const raw = await env.AUTH_KV.get(`upload:${id}`);
        if (!raw) return json({ error: "UPLOAD_EXPIRED" }, 404);
        if (!Number.isInteger(partNumber) || partNumber < 1 || partNumber > 10000) return json({ error: "INVALID_PART" }, 400);
        const meta = JSON.parse(raw);
        const upload = env.MY_BUCKET.resumeMultipartUpload(meta.key, meta.r2UploadId);
        const part = await upload.uploadPart(partNumber, request.body);
        return json({ partNumber, etag: part.etag });
      }

      if (path === "/api/upload/complete" && request.method === "POST") {
        const body = await request.json();
        const raw = await env.AUTH_KV.get(`upload:${body.uploadId}`);
        if (!raw) return json({ error: "UPLOAD_EXPIRED" }, 404);
        const meta = JSON.parse(raw);
        const upload = env.MY_BUCKET.resumeMultipartUpload(meta.key, meta.r2UploadId);
        if (meta.size === 0) {
          await upload.abort();
          await env.MY_BUCKET.put(meta.key, new Uint8Array(0), { httpMetadata: { contentType: meta.type } });
        } else await upload.complete((body.parts || []).map(p => ({ partNumber: p.partNumber, etag: p.etag })));
        await env.AUTH_KV.delete(`upload:${body.uploadId}`);
        await guard(env, "release", { size: meta.size });
        return json({ success: true, key: meta.key });
      }

      if (path.startsWith("/api/download/") && request.method === "GET") {
        const key = cleanKey(decodeURIComponent(path.slice("/api/download/".length)));
        const object = await env.MY_BUCKET.get(key);
        if (!object) return json({ error: "NOT_FOUND" }, 404);
        const headers = new Headers();
        object.writeHttpMetadata(headers);
        headers.set("ETag", object.httpEtag);
        headers.set("Content-Disposition", `attachment; filename*=UTF-8''${encodeURIComponent(key.split("/").pop())}`);
        headers.set("Cache-Control", "private, no-store");
        return new Response(object.body, { headers });
      }

      if (path === "/api/rename" && request.method === "POST") {
        const body = await request.json();
        const oldKey = cleanKey(body.key);
        const newName = safeName(body.newName);
        const isFolder = body.type === "folder";
        const newKey = isFolder ? `${oldKey.replace(/\/$/, "").slice(0, oldKey.replace(/\/$/, "").lastIndexOf("/") + 1)}${newName}/`
                                : `${oldKey.slice(0, oldKey.lastIndexOf("/") + 1)}${newName}`;
        if (oldKey === newKey) return json({ success: true });
        if (await env.MY_BUCKET.head(newKey)) return json({ error: "ALREADY_EXISTS" }, 409);
        const keys = isFolder ? await allObjects(env.MY_BUCKET, oldKey.endsWith("/") ? oldKey : oldKey + "/") : [{ key: oldKey }];
        if (!isFolder && !(await env.MY_BUCKET.head(oldKey))) return json({ error: "NOT_FOUND" }, 404);
        if (isFolder && !keys.length) return json({ error: "NOT_FOUND" }, 404);
        for (const item of keys) {
          const suffix = item.key.slice(oldKey.endsWith("/") ? oldKey.length : oldKey.length + 1);
          const dest = isFolder ? newKey + suffix : newKey;
          await copyObject(env.MY_BUCKET, item.key, dest);
        }
        for (const item of keys) await env.MY_BUCKET.delete(item.key);
        const favs = await getFavs(env);
        await env.AUTH_KV.put("favorites", JSON.stringify(favs.map(k => k === oldKey ? newKey : isFolder && k.startsWith(oldKey) ? newKey + k.slice(oldKey.length) : k)));
        return json({ success: true, key: newKey });
      }

      if (path === "/api/delete" && request.method === "POST") {
        const body = await request.json();
        const key = cleanKey(body.key);
        const isFolder = body.type === "folder";
        const keys = isFolder ? await allObjects(env.MY_BUCKET, key.endsWith("/") ? key : key + "/") : [{ key }];
        if (!isFolder && !(await env.MY_BUCKET.head(key))) return json({ error: "NOT_FOUND" }, 404);
        const batchId = randomToken(12);
        for (const item of keys) {
          const id = randomToken(18);
          await copyObject(env.MY_BUCKET, item.key, `_trash/${id}`, {
            originalKey: item.key, batchId, deletedAt: String(Date.now()), isFolder: String(isFolder)
          });
          await env.MY_BUCKET.delete(item.key);
        }
        return json({ success: true, batchId, count: keys.length });
      }

      if (path === "/api/trash" && request.method === "GET") {
        const objects = await allObjects(env.MY_BUCKET, "_trash/");
        const trash = [];
        for (const obj of objects) {
          const head = await env.MY_BUCKET.head(obj.key);
          const m = head?.customMetadata || {};
          trash.push({ id: obj.key.slice("_trash/".length), name: (m.originalKey || obj.key).split("/").filter(Boolean).pop(), originalKey: m.originalKey || "", size: obj.size, deletedAt: Number(m.deletedAt || obj.uploaded?.getTime?.() || Date.now()), batchId: m.batchId || "" });
        }
        return json({ trash });
      }

      if (path === "/api/restore" && request.method === "POST") {
        const body = await request.json();
        const trashKey = `_trash/${String(body.id || "")}`;
        if (trashKey.includes("/") && trashKey.split("/").length !== 2) return json({ error: "INVALID_TRASH_ID" }, 400);
        const obj = await env.MY_BUCKET.get(trashKey);
        if (!obj) return json({ error: "NOT_FOUND" }, 404);
        const meta = obj.customMetadata || {};
        const destination = cleanKey(meta.originalKey || "");
        if (await env.MY_BUCKET.head(destination)) return json({ error: "DESTINATION_EXISTS" }, 409);
        await env.MY_BUCKET.put(destination, obj.body, { httpMetadata: obj.httpMetadata, customMetadata: {} });
        await env.MY_BUCKET.delete(trashKey);
        return json({ success: true, key: destination });
      }

      if (path === "/api/permanent-delete" && request.method === "DELETE") {
        const body = await request.json();
        const id = String(body.id || "");
        if (!/^[A-Za-z0-9_-]{12,64}$/.test(id)) return json({ error: "INVALID_TRASH_ID" }, 400);
        await env.MY_BUCKET.delete(`_trash/${id}`);
        return json({ success: true });
      }

      return json({ error: "NOT_FOUND" }, 404);
    } catch (error) {
      const known = ["INVALID_PATH", "RESERVED_PATH", "INVALID_NAME", "NOT_FOUND"];
      const message = known.includes(error.message) ? error.message : "INTERNAL_ERROR";
      return json({ error: message }, known.includes(error.message) ? 400 : 500);
    }
  }
};

export class AuthLimiter {
  constructor(state) { this.state = state; }
  async fetch(request) {
    const action = new URL(request.url).pathname.slice(1);
    const body = await request.json().catch(() => ({}));
    const now = Date.now();
    let s = await this.state.storage.get("state") || { failures: 0, blockedUntil: 0, reserved: 0 };
    if (action === "check") {
      if (s.blockedUntil > now) return Response.json({ allowed: false, retryAfter: Math.ceil((s.blockedUntil-now)/1000) });
      return Response.json({ allowed: true });
    }
    if (action === "failure") {
      s.failures++;
      if (s.failures >= 5) { s.blockedUntil = now + Math.min(30 * 60 * 1000, 60 * 1000 * 2 ** Math.min(s.failures - 5, 4)); }
      await this.state.storage.put("state", s);
      return Response.json({ allowed: true, retryAfter: Math.max(0, Math.ceil((s.blockedUntil-now)/1000)) });
    }
    if (action === "success") {
      s.failures = 0; s.blockedUntil = 0;
      await this.state.storage.put("state", s);
      return Response.json({ allowed: true });
    }
    if (action === "reserve") {
      const size = Number(body.size || 0), used = Number(body.used || 0), capacity = Number(body.capacity || CAPACITY);
      const hold = (s.holds || []).filter(h => h.until > now);
      if (!Number.isSafeInteger(size) || size < 0 || used + hold.reduce((a, h) => a + h.size, 0) + size > capacity) return Response.json({ allowed: false });
      s.holds = [...hold, { size, until: now + 3600 * 1000 }];
      await this.state.storage.put("state", s);
      return Response.json({ allowed: true });
    }
    if (action === "release") {
      const i = (s.holds || []).findIndex(h => h.size === Number(body.size));
      if (i > -1) s.holds.splice(i, 1);
      await this.state.storage.put("state", s);
      return Response.json({ allowed: true });
    }
    return Response.json({ error: "NOT_FOUND" }, { status: 404 });
  }
}
