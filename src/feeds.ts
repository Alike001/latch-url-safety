// Open phishing and malware lists whose terms allow paid use, each fetched from its publisher.
// Not used: OpenPhish's community feed (non-commercial only), Phishing Army (CC BY-NC), URLhaus (needs an
// Auth-Key since October 2026), PhishTank (needs an application key).

import { cached, getText } from "./net.js";

const HOUR = 3600 * 1000;

export interface FeedMeta {
  key: "certpl" | "phishing_database" | "blocklistproject";
  name: string;
  /** What a listing means, for the answer. */
  lists: string;
  licence: string;
  homepage: string;
}

export const FEEDS: Record<FeedMeta["key"], FeedMeta> = {
  certpl: {
    key: "certpl",
    name: "CERT Polska Warning List",
    lists: "phishing and fraud domains, with every subdomain",
    licence: "any use, including commercial (cert.pl/en/warning-list)",
    homepage: "https://cert.pl/en/warning-list/",
  },
  phishing_database: {
    key: "phishing_database",
    name: "Phishing.Database",
    lists: "phishing links and domains it has tested as still active",
    licence: "MIT",
    homepage: "https://github.com/Phishing-Database/Phishing.Database",
  },
  blocklistproject: {
    key: "blocklistproject",
    name: "The Block List Project",
    lists: "phishing and malware domains",
    licence: "MIT",
    homepage: "https://github.com/blocklistproject/Lists",
  },
};

/** One host per line; "#" comments, blank lines and hosts-file prefixes are skipped. */
export function parseDomains(text: string): Set<string> {
  const out = new Set<string>();
  for (const raw of text.split("\n")) {
    const line = raw.trim().toLowerCase();
    if (!line || line.startsWith("#") || line.startsWith("!")) continue;
    const host = line.replace(/^(0\.0\.0\.0|127\.0\.0\.1)\s+/, "").split(/\s/)[0].replace(/\.$/, "");
    if (host) out.add(host);
  }
  return out;
}

/** A URL as lists write it: lower-case scheme and host, no fragment, no trailing slash. */
export function normalizeUrl(input: string): string | null {
  let u: URL;
  try {
    u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(input) ? input : `http://${input}`);
  } catch {
    return null;
  }
  u.hash = "";
  return `${u.protocol}//${u.host}${u.pathname}${u.search}`.replace(/\/$/, "").toLowerCase();
}

export function parseLinks(text: string): Set<string> {
  const out = new Set<string>();
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const n = normalizeUrl(line);
    if (n) out.add(n);
  }
  return out;
}

/** "# Last modified: 2026-07-06 00:40:29 UTC" from a Block List Project header. */
export function lastModified(text: string): string | null {
  return /^#\s*Last modified:\s*(\d{4}-\d{2}-\d{2})/m.exec(text.slice(0, 2000))?.[1] ?? null;
}

const PD = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master";

/** The parts named in a Phishing.Database manifest (large lists are split across files). */
async function manifestParts(dir: string): Promise<string[]> {
  const text = await getText(`${PD}/${dir}/${dir}.manifest.txt`, 8000);
  const parts = [...new Set(text.split("\n").map((l) => l.trim()).filter((l) => /^[\w.-]+\.txt$/.test(l)))];
  if (!parts.length) throw new Error(`raw.githubusercontent.com: empty manifest for ${dir}`);
  return parts.map((p) => `${PD}/${dir}/${p}`);
}

export interface Loaded {
  domains: Set<string>;
  links?: Set<string>;
  updated: string | null;
}

export const loaders: Record<FeedMeta["key"], () => Promise<Loaded>> = {
  certpl: () =>
    cached("certpl", HOUR, async () => ({
      domains: parseDomains(await getText("https://hole.cert.pl/domains/v2/domains.txt", 15000)),
      updated: null,
    })),
  phishing_database: () =>
    cached("phishing_database", HOUR, async () => {
      const [linkParts, domainParts] = await Promise.all([manifestParts("phishing-links-ACTIVE"), manifestParts("phishing-domains-ACTIVE")]);
      const [links, domains] = await Promise.all([
        Promise.all(linkParts.map((u) => getText(u, 15000))),
        Promise.all(domainParts.map((u) => getText(u, 15000))),
      ]);
      return { links: parseLinks(links.join("\n")), domains: parseDomains(domains.join("\n")), updated: null };
    }),
  blocklistproject: () =>
    cached("blocklistproject", 24 * HOUR, async () => {
      const base = "https://blocklistproject.github.io/Lists/alt-version";
      const [phishing, malware] = await Promise.all([getText(`${base}/phishing-nl.txt`, 15000), getText(`${base}/malware-nl.txt`, 15000)]);
      const domains = parseDomains(phishing);
      for (const d of parseDomains(malware)) domains.add(d);
      const dates = [lastModified(phishing), lastModified(malware)].filter((d): d is string => !!d).sort();
      return { domains, updated: dates[0] ?? null };
    }),
};
