// Is a URL listed for phishing or malware? Three open lists and two protective DNS resolvers, each a source;
// detections is the number of sources that flag the URL, its host or (where the list says so) a parent domain.
import { isIP } from "node:net";

import { checkDomain } from "./dns.js";
import { FEEDS, type FeedMeta, type Loaded, loaders, normalizeUrl } from "./feeds.js";

export class UrlError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export type Verdict = "Safe" | "Suspicious" | "Malicious" | "Unknown";

export interface Flag {
  source: string;
  matched: string;
  detail: string;
}

export interface Answer {
  url: string;
  host: string;
  verdict: Verdict;
  detections: number;
  sources_checked: number;
  flagged_by: Flag[];
  sources: string[];
  sources_unavailable: string[];
  host_resolves: boolean | null;
  summary: string;
  list_dates: Record<string, string>;
  checked_at: string;
}

/** The host of a URL given with or without a scheme; refang hxxp and [.] first. */
export function parseTarget(input: string): { url: string; host: string; normalized: string } {
  const raw = input
    .trim()
    .replace(/^hxxp/i, "http")
    .replace(/\[\.\]|\(\.\)/g, ".");
  if (!raw) throw new UrlError(400, "url_required", "Give url=, e.g. https://example.com/login.");
  if (/\s/.test(raw)) throw new UrlError(400, "invalid_url", "A URL has no spaces.");
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `http://${raw}`;
  let u: URL;
  try {
    u = new URL(withScheme);
  } catch {
    throw new UrlError(400, "invalid_url", `"${input.trim()}" is not a URL.`);
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new UrlError(422, "scheme_not_supported", `Only http and https URLs are checked, not ${u.protocol}`);
  const host = u.hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
  if (!host.includes(".") && !isIP(host)) throw new UrlError(400, "invalid_url", `"${host}" is not a public host name.`);
  return { url: raw, host, normalized: normalizeUrl(withScheme)! };
}

/** The host and each parent domain with at least two labels: a.b.example.com → b.example.com → example.com. */
export function parents(host: string): string[] {
  const labels = host.split(".");
  const out: string[] = [];
  for (let i = 0; i <= labels.length - 2; i++) out.push(labels.slice(i).join("."));
  return out;
}

/** The same URL with the other scheme, since lists record one or the other. */
function variants(normalized: string): string[] {
  return [normalized, normalized.replace(/^https:/, "http:"), normalized.replace(/^http:/, "https:")];
}

// Hosts where anyone can publish a page or a short link. A list entry for the whole host says nothing about one
// URL on it, so for these only an exact URL listing counts.
export const SHARED_HOSTS = new Set([
  "sites.google.com", "docs.google.com", "drive.google.com", "forms.gle", "storage.googleapis.com", "firebasestorage.googleapis.com",
  "bit.ly", "t.co", "tinyurl.com", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "buff.ly", "rebrand.ly", "t.ly", "shorturl.at",
  "000webhostapp.com", "weebly.com", "weeblysite.com", "wixsite.com", "wix.com", "blogspot.com", "wordpress.com", "github.io",
  "pages.dev", "workers.dev", "vercel.app", "netlify.app", "web.app", "firebaseapp.com", "glitch.me", "herokuapp.com",
  "onrender.com", "azurewebsites.net", "blob.core.windows.net", "s3.amazonaws.com", "dropbox.com", "dl.dropboxusercontent.com",
  "onedrive.live.com", "1drv.ms", "sharepoint.com", "notion.site", "linktr.ee", "ipfs.io", "duckdns.org", "ngrok.io",
  "ngrok-free.app", "translate.goog", "webflow.io", "framer.app", "godaddysites.com", "square.site", "mailchimpsites.com",
]);

export function matchFeed(key: FeedMeta["key"], data: Loaded, host: string, normalized: string): string | null {
  const usable = (h: string) => !SHARED_HOSTS.has(h) && data.domains.has(h);
  if (key === "certpl") return parents(host).find(usable) ?? null;
  if (key === "phishing_database") {
    // The bare root of a shared host (http://bit.ly) is the platform, not a page on it.
    const sharedRoot = SHARED_HOSTS.has(host) && /^https?:\/\/[^/?]+$/.test(normalized);
    const link = sharedRoot ? undefined : variants(normalized).find((v) => data.links?.has(v));
    if (link) return link;
    return usable(host) ? host : null;
  }
  const bare = host.replace(/^www\./, "");
  return usable(host) ? host : usable(bare) ? bare : null;
}

export async function checkUrl(input: string, now = new Date()): Promise<Answer> {
  const { url, host, normalized } = parseTarget(input);
  const ip = isIP(host) !== 0;
  const keys = Object.keys(FEEDS) as FeedMeta["key"][];
  const [feedResults, dns] = await Promise.all([
    Promise.allSettled(keys.map((k) => loaders[k]())),
    ip ? Promise.resolve(null) : checkDomain(host).catch((e: Error) => e),
  ]);

  const flagged: Flag[] = [];
  const sources: string[] = [];
  const unavailable: string[] = [];
  const dates: Record<string, string> = {};
  keys.forEach((key, i) => {
    const r = feedResults[i];
    const meta = FEEDS[key];
    if (r.status === "rejected") return void unavailable.push(meta.name);
    sources.push(meta.name);
    if (r.value.updated) dates[meta.name] = r.value.updated;
    const hit = matchFeed(key, r.value, host, normalized);
    if (hit) flagged.push({ source: meta.name, matched: hit, detail: `lists ${hit === host ? "this host" : hit.includes("/") ? "this URL" : `its parent domain ${hit}`} (${meta.lists})` });
  });

  let resolves: boolean | null = null;
  if (dns instanceof Error) unavailable.push("Cloudflare 1.1.1.2", "Quad9");
  else if (dns) {
    resolves = dns.baseline.status === "NOERROR" && dns.baseline.addresses.length > 0;
    for (const r of dns.resolvers) {
      const name = r.resolver.startsWith("Cloudflare") ? "Cloudflare 1.1.1.2" : "Quad9";
      sources.push(name);
      if (r.blocked) flagged.push({ source: name, matched: host, detail: `${r.resolver} refuses to resolve ${host}` });
    }
    for (const e of dns.errors) unavailable.push(e.startsWith("Cloudflare") ? "Cloudflare 1.1.1.2" : "Quad9");
  }

  const checked = sources.length;
  const detections = flagged.length;
  const verdict: Verdict = detections > 0 ? "Malicious" : resolves === false ? "Unknown" : checked >= 3 ? "Safe" : "Unknown";
  return {
    url,
    host,
    verdict,
    detections,
    sources_checked: checked,
    flagged_by: flagged,
    sources,
    sources_unavailable: unavailable,
    host_resolves: resolves,
    summary: summarize(url, host, verdict, flagged, sources, unavailable, resolves),
    list_dates: dates,
    checked_at: now.toISOString(),
  };
}

const and = (items: string[]) => (items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`);

export function summarize(url: string, host: string, verdict: Verdict, flagged: Flag[], sources: string[], unavailable: string[], resolves: boolean | null): string {
  const of = `${flagged.length} of ${sources.length} sources`;
  const missing = unavailable.length ? ` ${and(unavailable)} could not be reached.` : "";
  if (verdict === "Malicious") {
    return `Malicious: ${url} is flagged by ${of}: ${flagged.map((f) => `${f.source} ${f.detail}`).join("; ")}.${missing}`;
  }
  if (resolves === false) {
    return `Unknown: ${host} does not resolve in DNS, so nothing can be served from it now, and none of the ${sources.length} sources lists it.${missing}`;
  }
  if (verdict === "Safe") {
    return `Safe: ${url} is flagged by none of the ${sources.length} sources checked (${and(sources)}). Not being listed does not prove a page is harmless.${missing}`;
  }
  return `Unknown: only ${sources.length} sources could be checked, too few to call ${url} safe, and none of them lists it.${missing}`;
}
