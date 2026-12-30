// HTTP helpers: text and JSON GETs with a timeout, one retry on throttling or a dropped connection, and a cache.

const USER_AGENT = "latch-url-safety/1.0 (+https://github.com/Alike001/latch-url-safety)";

const cache = new Map<string, { until: number; value: Promise<unknown> }>();

/** Cache a load for ttl ms. A failed load is not kept, so the next question tries again. */
export function cached<T>(key: string, ttl: number, load: () => Promise<T>): Promise<T> {
  const hit = cache.get(key);
  if (hit && hit.until > Date.now()) return hit.value as Promise<T>;
  const value = load();
  cache.set(key, { until: Date.now() + ttl, value });
  value.catch(() => cache.delete(key));
  return value;
}

const retryable = (error: unknown) => /HTTP (408|429|5\d\d)|TimeoutError|TypeError|fetch failed/.test(String((error as Error).message));

async function once(url: string, accept: string, timeout: number): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(url, { headers: { "user-agent": USER_AGENT, accept }, signal: AbortSignal.timeout(timeout) });
  } catch (error) {
    throw new Error(`${new URL(url).host}: ${(error as Error).name}`);
  }
  if (!response.ok) throw new Error(`${new URL(url).host}: HTTP ${response.status}`);
  return response;
}

export async function get(url: string, accept = "*/*", timeout = 8000): Promise<Response> {
  try {
    return await once(url, accept, timeout);
  } catch (error) {
    if (!retryable(error)) throw error;
    await new Promise((r) => setTimeout(r, 500));
    return once(url, accept, timeout);
  }
}

export const getText = async (url: string, timeout?: number) => (await get(url, "text/plain, */*", timeout)).text();
export const getJson = async <T>(url: string, accept = "application/json", timeout?: number) => (await (await get(url, accept, timeout)).json()) as T;
