// Optional minimal Cloudflare Worker equivalent for RigLink Coord (KV-backed).
// Bind a KV namespace named `RIGLINK_KV` and set secret `COORD_SECRET` via `wrangler secret put COORD_SECRET`.
// Note: This Worker ONLY handles dynamic candidate registration/heartbeat/lookup (no Bearer tokens, files, or logs).

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/healthz") {
      return Response.json({ status: "ok", backend: "cloudflare-worker" });
    }

    const secret = request.headers.get("X-Coord-Secret") || "";
    if (!env.COORD_SECRET || !timingSafeEqual(secret, env.COORD_SECRET)) {
      return Response.json({ error: "unauthorized" }, { status: 401 });
    }

    if ((url.pathname === "/api/v1/register" || url.pathname === "/api/v1/heartbeat") && request.method === "POST") {
      const body = await request.json();
      if (!body.device_id) {
        return Response.json({ error: "device_id is required" }, { status: 400 });
      }
      const record = {
        device_id: body.device_id,
        host_name: body.host_name || "",
        candidates: Array.isArray(body.candidates) ? body.candidates : [],
        udp_port: body.udp_port || 0,
        cert_sha256_short: body.cert_sha256_short || "",
        observed_ip: request.headers.get("CF-Connecting-IP") || "",
        online: true,
        last_seen: new Date().toISOString(),
      };
      await env.RIGLINK_KV.put(`dev:${record.device_id}`, JSON.stringify(record), { expirationTtl: 180 });
      return Response.json(record);
    }

    if (url.pathname.startsWith("/api/v1/device/") && request.method === "GET") {
      const id = decodeURIComponent(url.pathname.slice("/api/v1/device/".length));
      const raw = await env.RIGLINK_KV.get(`dev:${id}`);
      if (!raw) {
        return Response.json({ error: "device not found" }, { status: 404 });
      }
      return new Response(raw, { headers: { "Content-Type": "application/json" } });
    }

    if (url.pathname === "/api/v1/devices" && request.method === "GET") {
      const listed = await env.RIGLINK_KV.list({ prefix: "dev:" });
      const devices = [];
      for (const k of listed.keys) {
        const raw = await env.RIGLINK_KV.get(k.name);
        if (raw) devices.push(JSON.parse(raw));
      }
      return Response.json({ devices });
    }

    return Response.json({ error: "not found" }, { status: 404 });
  },
};

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}
