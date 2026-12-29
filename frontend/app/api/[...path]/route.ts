import type { NextRequest } from "next/server";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

const BODY_LIMIT = 4 * 1024 * 1024;
const FORWARDED_HEADERS = ["authorization", "cookie", "content-type", "sec-fetch-site"] as const;
const UNSAFE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function dashboardOrigin(request: NextRequest) {
  const host = request.headers.get("host") ?? request.nextUrl.host;
  const configured = process.env.AURORA_WEB_ORIGIN;
  if (configured && new URL(configured).host === host) return new URL(configured).origin;
  return new URL(`${request.nextUrl.protocol}//${host}`).origin;
}

async function requestBody(request: NextRequest) {
  if (!request.body) return null;
  const reader = request.body.getReader();
  let size = 0;
  const pieces: Uint8Array[] = [];
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) return Buffer.concat(pieces, size);
      size += value.byteLength;
      if (size > BODY_LIMIT) {
        await reader.cancel();
        return null;
      }
      pieces.push(value);
    }
  } finally {
    reader.releaseLock();
  }
}

async function proxy(request: NextRequest, { params }: { params: Promise<{ path: string[] }> }) {
  const { path } = await params;
  if (path.some(part => part === "." || part === ".." || part.includes("\\"))) {
    return Response.json({ detail: "Invalid API path." }, { status: 400 });
  }
  const origin = dashboardOrigin(request);
  const suppliedOrigin = request.headers.get("origin");
  const write = UNSAFE_METHODS.has(request.method);
  const probeReport = request.method === "POST" && path.length === 1 && path[0] === "probe-observations";
  if (probeReport && !(origin.startsWith("https://") && process.env.AURORA_WEB_ORIGIN === origin)) {
    return Response.json({ detail: "Configure an HTTPS dashboard origin for remote probe reports." }, { status: 403 });
  }
  if (write && !probeReport && (
    suppliedOrigin !== origin || ![null, "same-origin"].includes(request.headers.get("sec-fetch-site"))
  )) {
    return Response.json({ detail: "Use Aurora’s dashboard to make this change." }, { status: 403 });
  }

  const headers = new Headers();
  for (const name of FORWARDED_HEADERS) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  // Browsers typically omit Origin on same-origin GET requests. The local-only
  // workspace backup endpoint needs the dashboard origin to validate its scope.
  headers.set("origin", origin);
  // Only an explicitly configured HTTPS origin can assert TLS behind a proxy.
  if (process.env.AURORA_WEB_ORIGIN === origin && origin.startsWith("https://")) {
    headers.set("x-forwarded-proto", "https");
  }

  let body: Buffer | null = null;
  if (write && request.body) {
    if (Number(request.headers.get("content-length")) > BODY_LIMIT || !(body = await requestBody(request))) {
      return Response.json({ detail: "The request is too large." }, { status: 413 });
    }
  }
  const backend = process.env.AURORA_API_URL ?? "http://127.0.0.1:8000";
  try {
    const url = new URL(`/api/${path.map(encodeURIComponent).join("/")}${request.nextUrl.search}`, backend);
    const upstream = await fetch(url, {
      method: request.method, headers, body, cache: "no-store", redirect: "manual", signal: request.signal,
    });
    const output = new Headers({ "Cache-Control": "no-store" });
    for (const name of ["content-type", "retry-after"]) {
      const value = upstream.headers.get(name);
      if (value) output.set(name, value);
    }
    for (const cookie of upstream.headers.getSetCookie()) output.append("set-cookie", cookie);
    if (upstream.status >= 300 && upstream.status < 400) {
      return Response.json({ detail: "Aurora API returned an unexpected redirect." }, { status: 502 });
    }
    return new Response(upstream.body, { status: upstream.status, headers: output });
  } catch {
    return Response.json({ detail: "Aurora’s backend is unavailable." }, { status: 502 });
  }
}

export { proxy as GET, proxy as HEAD, proxy as POST, proxy as PUT, proxy as PATCH, proxy as DELETE };
