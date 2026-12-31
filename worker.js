/**
 * MY DESIRE Worker: static site + authenticated LiveKit API.
 * Required runtime secrets/variables: SUPABASE_URL, SUPABASE_ANON_KEY,
 * LIVEKIT_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET.
 */
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type,Authorization",
  "Cache-Control": "no-store"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...cors, "Content-Type": "application/json; charset=utf-8" }
  });
}
function b64url(input) {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
async function signJwt(payload, secret) {
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = b64url(JSON.stringify(payload));
  const message = header + "." + body;
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const signature = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message)));
  return message + "." + b64url(signature);
}
function required(env, names) {
  const missing = names.filter(name => !String(env[name] || "").trim());
  return missing.length ? "Missing Worker runtime setting(s): " + missing.join(", ") : "";
}
function supabaseBase(env) {
  return String(env.SUPABASE_URL || "").trim().replace(/\/+$/, "").replace(/\/rest\/v1$/i, "");
}
async function authenticate(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.match(/^Bearer\s+(.+)$/i)?.[1];
  if (!token) throw new Error("Please log in again.");
  const response = await fetch(supabaseBase(env) + "/auth/v1/user", {
    headers: { apikey: env.SUPABASE_ANON_KEY, Authorization: "Bearer " + token }
  });
  const user = await response.json().catch(() => null);
  if (!response.ok || !user?.id) throw new Error("Your MY DESIRE session is invalid. Please log in again.");
  return { user, token };
}
async function dbRequest(env, token, path, options = {}) {
  const response = await fetch(supabaseBase(env) + "/rest/v1/" + path, {
    method: options.method || "GET",
    headers: {
      apikey: env.SUPABASE_ANON_KEY,
      Authorization: "Bearer " + token,
      "Content-Type": "application/json",
      Prefer: options.prefer || "return=representation"
    },
    body: options.body ? JSON.stringify(options.body) : undefined
  });
  const raw = await response.text();
  let data;
  try { data = raw ? JSON.parse(raw) : null; } catch { data = raw; }
  if (!response.ok) {
    const message = data && (data.message || data.error_description || data.error) || "Supabase request failed";
    throw new Error(message + " (database HTTP " + response.status + ")");
  }
  return data;
}
async function liveToken(env, user, roomName, canPublish) {
  const now = Math.floor(Date.now() / 1000);
  const identity = String(user.id);
  return signJwt({
    iss: env.LIVEKIT_API_KEY,
    sub: identity,
    nbf: now - 5,
    iat: now,
    exp: now + 60 * 60 * 4,
    name: user.user_metadata?.full_name || user.email || identity.slice(0, 8),
    video: {
      room: roomName,
      roomJoin: true,
      canPublish: Boolean(canPublish),
      canSubscribe: true,
      canPublishData: true
    }
  }, env.LIVEKIT_API_SECRET);
}
async function handleLive(request, env, url) {
  const missing = required(env, ["SUPABASE_URL", "SUPABASE_ANON_KEY", "LIVEKIT_URL", "LIVEKIT_API_KEY", "LIVEKIT_API_SECRET"]);
  if (missing) return json({ error: missing }, 400);
  const { user, token: userToken } = await authenticate(request, env);
  const action = url.pathname.split("/").filter(Boolean).pop();
  const body = await request.json().catch(() => ({}));
  if (action === "start") {
    const id = crypto.randomUUID();
    const roomName = "mydesire-" + id;
    const rows = await dbRequest(env, userToken, "live_streams?select=id,host_user_id,title,room_name,stream_status,created_at", {
      method: "POST",
      body: {
        id,
        host_user_id: user.id,
        title: String(body.title || "Live on My Desire").slice(0, 100),
        room_name: roomName,
        stream_status: "live",
        started_at: new Date().toISOString()
      }
    });
    const stream = Array.isArray(rows) ? rows[0] : rows;
    if (!stream?.id) throw new Error("The live stream record was not created.");
    return json({
      stream,
      serverUrl: String(env.LIVEKIT_URL).replace(/^http/i, "ws").replace(/\/$/, ""),
      token: await liveToken(env, user, roomName, true)
    });
  }
  if (action === "join") {
    const streamId = String(body.streamId || "");
    if (!/^[0-9a-f-]{36}$/i.test(streamId)) return json({ error: "Invalid live stream ID." }, 400);
    const rows = await dbRequest(env, userToken,
      "live_streams?select=id,host_user_id,title,room_name,stream_status&id=eq." + encodeURIComponent(streamId) + "&stream_status=eq.live&limit=1"
    );
    const stream = Array.isArray(rows) ? rows[0] : null;
    if (!stream?.room_name) return json({ error: "This live broadcast has ended or is unavailable." }, 404);
    return json({
      stream,
      serverUrl: String(env.LIVEKIT_URL).replace(/^http/i, "ws").replace(/\/$/, ""),
      token: await liveToken(env, user, stream.room_name, false)
    });
  }
  if (action === "end") {
    const streamId = String(body.streamId || "");
    if (!/^[0-9a-f-]{36}$/i.test(streamId)) return json({ error: "Invalid live stream ID." }, 400);
    const rows = await dbRequest(env, userToken,
      "live_streams?id=eq." + encodeURIComponent(streamId) + "&host_user_id=eq." + encodeURIComponent(user.id) + "&select=id",
      {
        method: "PATCH",
        body: { stream_status: "ended", ended_at: new Date().toISOString() }
      }
    );
    if (!Array.isArray(rows) || !rows.length) return json({ error: "Live stream not found or you are not its host." }, 404);
    return json({ ok: true });
  }
  return json({ error: "Unknown live action." }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    if (url.pathname.startsWith("/api/live/")) {
      if (request.method !== "POST") return json({ error: "Method not allowed." }, 405);
      try { return await handleLive(request, env, url); }
      catch (error) { return json({ error: error?.message || "Live service failed." }, 400); }
    }
    if (url.pathname === "/api/health") {
      const missing = required(env, ["SUPABASE_URL", "SUPABASE_ANON_KEY", "LIVEKIT_URL", "LIVEKIT_API_KEY", "LIVEKIT_API_SECRET"]);
      return json({
        ok: !missing,
        service: "my-desire-live-api",
        supabaseConfigured: Boolean(env.SUPABASE_URL && env.SUPABASE_ANON_KEY),
        livekitConfigured: Boolean(env.LIVEKIT_URL && env.LIVEKIT_API_KEY && env.LIVEKIT_API_SECRET),
        error: missing || undefined
      }, missing ? 503 : 200);
    }
    if (!env.ASSETS || typeof env.ASSETS.fetch !== "function") {
      return new Response("MY DESIRE frontend asset binding is unavailable.", { status: 503 });
    }
    const response = await env.ASSETS.fetch(request);
    const headers = new Headers(response.headers);
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
    headers.set("X-Frame-Options", "SAMEORIGIN");
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
  }
};
