const corsHeaders = {
  "Access-Control-Allow-Origin": "",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "Cache-Control": "no-store"
};

const json = (data, status = 200, extra = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...corsHeaders, ...extra }
  });

const hex = bytes => [...new Uint8Array(bytes)].map(x => x.toString(16).padStart(2, "0")).join("");
const fromHex = value => new Uint8Array(value.match(/.{2}/g).map(x => parseInt(x, 16)));

async function sha256(value) {
  return hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
}

async function verifyPassword(password, encoded) {
  // Format: pbkdf2-sha256$iterations$saltHex$hashHex
  const parts = String(encoded || "").split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2-sha256") return false;
  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 1000000) return false;
  try {
    const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: fromHex(parts[2]), iterations }, key, 256);
    const actual = hex(bits);
    if (actual.length !== parts[3].length) return false;
    let diff = 0;
    for (let i = 0; i < actual.length; i++) diff |= actual.charCodeAt(i) ^ parts[3].charCodeAt(i);
    return diff === 0;
  } catch { return false; }
}

async function sign(value, secret) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value)));
}

function cookieValue(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const part = cookie.split(";").map(x => x.trim()).find(x => x.startsWith(name + "="));
  return part ? decodeURIComponent(part.slice(name.length + 1)) : "";
}

function sameOrigin(request, env) {
  const origin = request.headers.get("Origin");
  return !origin || origin === env.SITE_ORIGIN;
}

async function sessionValid(request, env) {
  const token = cookieValue(request, "__Host-apkmaster_session");
  if (!token || !env.SESSION_SECRET) return false;
  const [id, signature] = token.split(".");
  if (!id || !signature) return false;
  const expected = await sign(id, env.SESSION_SECRET);
  if (signature !== expected) return false;
  const tokenHash = await sha256(token);
  const row = await env.DB.prepare("SELECT expires_at FROM admin_sessions WHERE token_hash = ?").bind(tokenHash).first();
  return !!row && row.expires_at > Math.floor(Date.now() / 1000);
}

function sessionCookie(value, maxAge) {
  return `__Host-apkmaster_session=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

async function handle(request, env) {
  const url = new URL(request.url);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders });

  if (url.pathname === "/api/health" && request.method === "GET") {
    return json({ ok: true, service: "APKMASTER API", database: !!env.DB });
  }

  if (url.pathname === "/api/apps" && request.method === "GET") {
    if (!env.DB) return json({ error: "Database not configured" }, 503);
    const { results } = await env.DB.prepare(
      "SELECT id,name,developer,category,version,size,updated,emoji,description,permissions_note AS permissionsNote,download_url AS downloadUrl,package_name AS packageName,sha256,status FROM apps WHERE status='published' ORDER BY updated_at DESC"
    ).all();
    return json({ apps: results || [] }, 200, { "Cache-Control": "public, max-age=60" });
  }

  if (url.pathname === "/api/admin/login" && request.method === "POST") {
    if (!sameOrigin(request, env)) return json({ error: "Origin rejected" }, 403);
    if (!env.DB || !env.ADMIN_USERNAME || !env.ADMIN_PASSWORD_HASH || !env.SESSION_SECRET || !env.SITE_ORIGIN) {
      return json({ error: "Admin service is not configured" }, 503);
    }
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const ipHash = await sha256(ip + env.SESSION_SECRET);
    const now = Math.floor(Date.now() / 1000);
    const attempt = await env.DB.prepare("SELECT attempts,window_started FROM login_attempts WHERE ip_hash=?").bind(ipHash).first();
    if (attempt && now - attempt.window_started < 900 && attempt.attempts >= 8) {
      return json({ error: "Too many attempts. Try again in 15 minutes." }, 429);
    }
    let body;
    try { body = await request.json(); } catch { return json({ error: "Invalid request" }, 400); }
    const validUser = typeof body.username === "string" && body.username === env.ADMIN_USERNAME;
    const validPass = typeof body.password === "string" && body.password.length <= 256 &&
      await verifyPassword(body.password, env.ADMIN_PASSWORD_HASH);
    if (!validUser || !validPass) {
      if (attempt && now - attempt.window_started < 900) {
        await env.DB.prepare("UPDATE login_attempts SET attempts=attempts+1 WHERE ip_hash=?").bind(ipHash).run();
      } else {
        await env.DB.prepare("INSERT OR REPLACE INTO login_attempts(ip_hash,attempts,window_started) VALUES(?,?,?)").bind(ipHash,1,now).run();
      }
      return json({ error: "Invalid username or password" }, 401);
    }
    await env.DB.prepare("DELETE FROM login_attempts WHERE ip_hash=?").bind(ipHash).run();
    const id = hex(crypto.getRandomValues(new Uint8Array(32)));
    const token = id + "." + await sign(id, env.SESSION_SECRET);
    const expires = now + 60 * 60 * 12;
    await env.DB.prepare("INSERT INTO admin_sessions(token_hash,created_at,expires_at) VALUES(?,?,?)")
      .bind(await sha256(token), now, expires).run();
    return json({ ok: true }, 200, { "Set-Cookie": sessionCookie(token, 43200) });
  }

  if (url.pathname === "/api/admin/logout" && request.method === "POST") {
    if (!sameOrigin(request, env)) return json({ error: "Origin rejected" }, 403);
    const token = cookieValue(request, "__Host-apkmaster_session");
    if (token && env.DB) await env.DB.prepare("DELETE FROM admin_sessions WHERE token_hash=?").bind(await sha256(token)).run();
    return json({ ok: true }, 200, { "Set-Cookie": sessionCookie("", 0) });
  }

  if (url.pathname.startsWith("/api/admin/")) {
    if (!sameOrigin(request, env)) return json({ error: "Origin rejected" }, 403);
    if (!await sessionValid(request, env)) return json({ error: "Authentication required" }, 401);
    if (url.pathname === "/api/admin/me" && request.method === "GET") return json({ authenticated: true, username: env.ADMIN_USERNAME });

    if (url.pathname === "/api/admin/apps" && request.method === "GET") {
      const { results } = await env.DB.prepare("SELECT * FROM apps ORDER BY updated_at DESC").all();
      return json({ apps: results || [] });
    }

    if (url.pathname === "/api/admin/apps" && request.method === "POST") {
      let body;
      try {
        const raw = await request.text();
        if (raw.length > 20000) return json({ error: "Request too large" }, 413);
        body = JSON.parse(raw);
      } catch { return json({ error: "Invalid JSON" }, 400); }
      const fields = ["name","developer","category","version","description","downloadUrl"];
      if (fields.some(k => typeof body[k] !== "string" || !body[k].trim() || body[k].length > (k === "description" ? 4000 : 240))) {
        return json({ error: "Required app fields are missing or too long" }, 400);
      }
      if (!/^https:\/\//i.test(body.downloadUrl)) return json({ error: "A valid HTTPS download URL is required" }, 400);
      const id = crypto.randomUUID();
      const now = new Date().toISOString();
      await env.DB.prepare("INSERT INTO apps(id,name,developer,category,version,size,updated,emoji,description,permissions_note,download_url,package_name,sha256,status,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(id,body.name.trim(),body.developer.trim(),body.category.trim(),body.version.trim(),String(body.size || ""),String(body.updated || now.slice(0,10)),String(body.emoji || "📱"),body.description.trim(),String(body.permissionsNote || ""),body.downloadUrl.trim(),String(body.packageName || ""),String(body.sha256 || ""),body.status === "draft" ? "draft" : "published",now).run();
      return json({ ok: true, id }, 201);
    }

    const appMatch = url.pathname.match(/^\/api\/admin\/apps\/([a-zA-Z0-9_-]+)$/);
    if (appMatch && request.method === "PATCH") {
      let body;
      try { const raw = await request.text(); if (raw.length > 20000) return json({ error: "Request too large" }, 413); body = JSON.parse(raw); }
      catch { return json({ error: "Invalid JSON" }, 400); }
      const allowed = ["name","developer","category","version","size","updated","emoji","description","permissionsNote","downloadUrl","packageName","sha256","status"];
      const current = await env.DB.prepare("SELECT * FROM apps WHERE id=?").bind(appMatch[1]).first();
      if (!current) return json({ error: "App not found" }, 404);
      const merged = { ...current, ...body };
      if (["name","developer","category","version","description"].some(k => typeof merged[k] !== "string" || !merged[k].trim())) return json({ error: "Invalid required fields" }, 400);
      if (typeof merged.downloadUrl !== "string" || !/^https:\/\//i.test(merged.downloadUrl)) return json({ error: "A valid HTTPS download URL is required" }, 400);
      const status = ["draft","published","disabled"].includes(merged.status) ? merged.status : "published";
      const now = new Date().toISOString();
      await env.DB.prepare("UPDATE apps SET name=?,developer=?,category=?,version=?,size=?,updated=?,emoji=?,description=?,permissions_note=?,download_url=?,package_name=?,sha256=?,status=?,updated_at=? WHERE id=?")
        .bind(merged.name,merged.developer,merged.category,merged.version,String(merged.size || ""),String(merged.updated || ""),String(merged.emoji || "📱"),merged.description,String(merged.permissionsNote || merged.permissions_note || ""),merged.downloadUrl,String(merged.packageName || merged.package_name || ""),String(merged.sha256 || ""),status,now,appMatch[1]).run();
      return json({ ok: true });
    }
    if (appMatch && request.method === "DELETE") {
      await env.DB.prepare("DELETE FROM apps WHERE id=?").bind(appMatch[1]).run();
      return json({ ok: true });
    }
    return json({ error: "Not found" }, 404);
  }

  return json({ error: "Not found" }, 404);
}

export default {
  async fetch(request, env) {
    try {
      if (new URL(request.url).pathname.startsWith("/api/")) return await handle(request, env);
      return env.ASSETS.fetch(request);
    } catch (error) {
      console.error("APKMASTER request error", error);
      return json({ error: "Internal server error" }, 500);
    }
  }
};
