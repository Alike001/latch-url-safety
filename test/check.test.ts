// Offline tests: small extracts of the three lists (format as published, 2026-12-30) and a mocked DNS check.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { lastModified, normalizeUrl, parseDomains, parseLinks } from "../src/feeds.js";

const CERTPL = "2026workclothesvipqx.shop\nbank-pl-logowanie.online\n";
const PD_LINKS = "http://000000000a0uutlook.weebly.com\nhttp://bit.ly\nhttps://sites.google.com/view/secure-login-acct\n";
const PD_DOMAINS = "rtyfsd43dsf43.duckdns.org\nsites.google.com\nbit.ly\n";
const BLP = "# Title: Phishing Block List\n# License: MIT\n# Last modified: 2026-07-06 00:40:29 UTC\n#\n\nmalware.wicar.org\n000webhostapp.com\n";
const MANIFEST = (name: string) => `${name}1.txt\n${name}1.txt\n`;

function fakeFetch(down: string[] = []) {
  return vi.fn(async (input: string | URL) => {
    const url = String(input);
    if (down.some((d) => url.includes(d))) throw new TypeError("fetch failed");
    const body =
      url.includes("hole.cert.pl") ? CERTPL
      : url.endsWith("phishing-links-ACTIVE.manifest.txt") ? MANIFEST("phishing-links-ACTIVE")
      : url.endsWith("phishing-domains-ACTIVE.manifest.txt") ? MANIFEST("phishing-domains-ACTIVE")
      : url.endsWith("phishing-links-ACTIVE1.txt") ? PD_LINKS
      : url.endsWith("phishing-domains-ACTIVE1.txt") ? PD_DOMAINS
      : url.includes("blocklistproject") ? BLP
      : null;
    if (body === null) throw new TypeError(`unexpected fetch ${url}`);
    return new Response(body, { status: 200 });
  });
}

/** DNS as the live resolvers answered: blocked names are refused by both protective resolvers. */
function mockDns(blocked: string[], missing: string[] = []) {
  vi.doMock("../src/dns.js", () => ({
    checkDomain: async (host: string) => ({
      baseline: { resolver: "Google", status: missing.includes(host) ? "NXDOMAIN" : "NOERROR", addresses: missing.includes(host) ? [] : ["192.0.2.1"], blocked: false },
      resolvers: [
        { resolver: "Cloudflare's malware-blocking resolver 1.1.1.2", status: "NOERROR", addresses: [], blocked: blocked.includes(host) },
        { resolver: "Quad9's threat-blocking resolver 9.9.9.9", status: "NOERROR", addresses: [], blocked: blocked.includes(host) },
      ],
      errors: [],
    }),
  }));
}

beforeEach(() => vi.resetModules());
afterEach(() => {
  vi.unstubAllGlobals();
  vi.doUnmock("../src/dns.js");
});

async function check(url: string, opts: { blocked?: string[]; missing?: string[]; down?: string[] } = {}) {
  vi.stubGlobal("fetch", fakeFetch(opts.down));
  mockDns(opts.blocked ?? [], opts.missing ?? []);
  const { checkUrl } = await import("../src/check.js");
  return checkUrl(url, new Date("2026-12-30T12:00:00Z"));
}

describe("checkUrl", () => {
  it("counts each source that flags the URL and names it", async () => {
    const a = await check("http://malware.wicar.org/data/eicar.com", { blocked: ["malware.wicar.org"] });
    expect(a).toMatchObject({ verdict: "Malicious", detections: 3, sources_checked: 5 });
    expect(a.flagged_by.map((f) => f.source)).toEqual(["The Block List Project", "Cloudflare 1.1.1.2", "Quad9"]);
    expect(a.summary).toMatch(/^Malicious: http:\/\/malware\.wicar\.org\/data\/eicar\.com is flagged by 3 of 5 sources: The Block List Project lists this host/);
    expect(a.list_dates).toEqual({ "The Block List Project": "2026-07-06" });
  });

  it("matches CERT Polska entries for every subdomain, as CERT Polska asks", async () => {
    const a = await check("https://login.2026workclothesvipqx.shop/x");
    expect(a.flagged_by).toEqual([
      { source: "CERT Polska Warning List", matched: "2026workclothesvipqx.shop", detail: "lists its parent domain 2026workclothesvipqx.shop (phishing and fraud domains, with every subdomain)" },
    ]);
  });

  it("matches a listed URL under either scheme", async () => {
    const a = await check("https://000000000a0uutlook.weebly.com/");
    expect(a.flagged_by[0]).toMatchObject({ source: "Phishing.Database", matched: "http://000000000a0uutlook.weebly.com" });
  });

  it("never flags a whole shared host, only a listed URL on it", async () => {
    for (const u of ["https://sites.google.com/", "bit.ly", "https://000webhostapp.com"]) {
      expect((await check(u)).detections, u).toBe(0);
    }
    const listed = await check("https://sites.google.com/view/secure-login-acct");
    expect(listed.flagged_by.map((f) => f.source)).toEqual(["Phishing.Database"]);
  });

  it("calls an unlisted, resolving URL Safe and says what that does not prove", async () => {
    const a = await check("https://www.wikipedia.org");
    expect(a).toMatchObject({ verdict: "Safe", detections: 0, host_resolves: true });
    expect(a.summary).toContain("Not being listed does not prove a page is harmless.");
  });

  it("calls a name that does not resolve Unknown, not Safe", async () => {
    const a = await check("http://nonexistent-zz9q.example", { missing: ["nonexistent-zz9q.example"] });
    expect(a).toMatchObject({ verdict: "Unknown", detections: 0, host_resolves: false });
  });

  it("names lists it could not fetch, and says Unknown when too few sources answered", async () => {
    const a = await check("https://example.org", { down: ["hole.cert.pl", "githubusercontent", "blocklistproject"] });
    expect(a.sources_unavailable).toEqual(["CERT Polska Warning List", "Phishing.Database", "The Block List Project"]);
    expect(a.verdict).toBe("Unknown");
    expect(a.summary).toContain("could not be reached");
  });

  it("refangs hxxp and [.] and refuses what is not a web URL", async () => {
    expect((await check("hxxp://malware[.]wicar[.]org/x")).host).toBe("malware.wicar.org");
    await expect(check("ftp://example.com/file")).rejects.toMatchObject({ status: 422, code: "scheme_not_supported" });
    await expect(check("localhost")).rejects.toMatchObject({ status: 400, code: "invalid_url" });
    await expect(check("")).rejects.toMatchObject({ status: 400, code: "url_required" });
  });
});

describe("parsing", () => {
  it("reads domain lists, link lists and the list date", () => {
    expect([...parseDomains(BLP)]).toEqual(["malware.wicar.org", "000webhostapp.com"]);
    expect([...parseDomains("0.0.0.0 evil.example\n127.0.0.1 bad.example.\n")]).toEqual(["evil.example", "bad.example"]);
    expect(parseLinks(PD_LINKS).has("http://000000000a0uutlook.weebly.com")).toBe(true);
    expect(lastModified(BLP)).toBe("2026-07-06");
    expect(normalizeUrl("HTTP://Example.COM/Path/#frag")).toBe("http://example.com/path");
  });
});
