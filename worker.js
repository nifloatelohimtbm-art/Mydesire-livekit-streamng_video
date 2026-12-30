/**
 * MY DESIRE Cloudflare Worker entry point.
 * Static frontend files are served through the ASSETS binding; requests
 * under /api are handled by this Worker so cloud APIs can be added here.
 */
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return Response.json({
        ok: true,
        service: "my-desire",
        runtime: "cloudflare-worker",
        assetsBound: Boolean(env.ASSETS)
      }, {
        headers: {
          "Cache-Control": "no-store",
          "Access-Control-Allow-Origin": "*"
        }
      });
    }

    if (!env.ASSETS || typeof env.ASSETS.fetch !== "function") {
      return new Response("MY DESIRE frontend asset binding is unavailable.", {
        status: 503,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" }
      });
    }

    const response = await env.ASSETS.fetch(request);
    const headers = new Headers(response.headers);
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
    headers.set("X-Frame-Options", "SAMEORIGIN");
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers
    });
  }
};
