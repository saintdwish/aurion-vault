export async function onRequest(context) {
  const { request, env } = context;
  const upstream = env.VAULT_WORKER_URL;
  if (!upstream) return new Response("VAULT_WORKER_URL is not configured", { status: 503 });
  const incoming = new URL(request.url);
  const target = new URL(incoming.pathname + incoming.search, upstream);
  const headers = new Headers(request.headers);
  headers.delete("Host");
  const forwarded = new Request(target.toString(), {
    method: request.method,
    headers,
    body: ["GET", "HEAD"].includes(request.method) ? undefined : request.body,
    redirect: "manual"
  });
  const response = await fetch(forwarded);
  const outHeaders = new Headers(response.headers);
  outHeaders.delete("Access-Control-Allow-Origin");
  outHeaders.delete("Access-Control-Allow-Credentials");
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers: outHeaders });
}
