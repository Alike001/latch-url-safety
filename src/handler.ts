import type { IncomingMessage, ServerResponse } from "node:http";

import { checkUrl, UrlError } from "./check.js";
import { FEEDS } from "./feeds.js";

export const ABOUT = {
  name: "Latch URL Safety",
  intent: "URL_SAFE_GENERAL",
  description:
    "Is a URL listed for phishing or malware? It is looked up in three open lists whose terms allow paid use (CERT Polska " +
    "Warning List, Phishing.Database, The Block List Project), each fetched from its publisher, and in two protective DNS " +
    "resolvers run by different organisations (Cloudflare 1.1.1.2, Quad9), compared with unfiltered DNS. detections is the " +
    "number of those sources that flag it, and each one is named. The URL itself is never opened.",
  endpoint: "GET /url-safe?url=<URL or host>",
  lists: Object.values(FEEDS).map((f) => ({ name: f.name, lists: f.lists, licence: f.licence, homepage: f.homepage })),
  examples: ["/url-safe?url=https://www.wikipedia.org", "/url-safe?url=http://malware.wicar.org/data/eicar.com"],
  source_code: "https://github.com/Alike001/latch-url-safety",
};

function send(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status;
  res.setHeader("content-type", "application/json; charset=utf-8");
  res.setHeader("cache-control", "no-store");
  res.end(JSON.stringify(body));
}

export async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = new URL(req.url ?? "/", "http://localhost");
  if (req.method !== "GET" && req.method !== "HEAD") return send(res, 405, { error: "method_not_allowed" });
  if (url.pathname === "/health") return send(res, 200, { ok: true, node: process.version });
  const isCheck = url.pathname === "/url-safe" || url.pathname === "/api/url-safe";
  const isRoot = url.pathname === "/" || url.pathname === "/api" || url.pathname === "/api/index";
  if (!isCheck && !isRoot) return send(res, 404, { error: "not_found", see: "/" });
  const target = (url.searchParams.get("url") ?? url.searchParams.get("domain") ?? "").trim();
  if (isRoot && !target) return send(res, 200, ABOUT);
  if (target.length > 2048) return send(res, 400, { error: "input_too_long" });
  try {
    const answer = await checkUrl(target);
    // The question as received and the answer sent, so a validation run can be checked afterwards.
    console.log(JSON.stringify({ query: url.search, answer }));
    send(res, 200, answer);
  } catch (error) {
    if (error instanceof UrlError) {
      console.log(JSON.stringify({ query: url.search, status: error.status, error: error.code }));
      return send(res, error.status, { error: error.code, message: error.message, url: target });
    }
    console.error(error);
    console.log(JSON.stringify({ query: url.search, status: 502, error: String((error as Error).message) }));
    send(res, 502, { error: "upstream_error", message: String((error as Error).message), url: target });
  }
}
