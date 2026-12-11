/**
 * Node entry (`@dns-aid/core/node`): classic DNS transport plus a URL guard
 * that resolves hostnames, so a public name pointing at an internal address
 * (169.254.169.254, 10/8, ...) can't be used to make discovery fetch it.
 */
import { lookup } from "node:dns/promises";
import { discover as coreDiscover, type DiscovererDeps } from "./discover.js";
import { defaultUrlGuard, isIpLiteral, isPrivateAddress, type UrlGuard } from "./fetch.js";
import { Do53Transport } from "./transport/do53.js";
import type { DiscoverOptions, DiscoveryResult } from "./types.js";

export { Do53Transport, type Do53Options } from "./transport/do53.js";

/** defaultUrlGuard, plus: every address the hostname resolves to must be public. */
export const nodeUrlGuard: UrlGuard = async (url) => {
  if (!(await defaultUrlGuard(url))) return false;
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (isIpLiteral(host)) return true; // already checked by defaultUrlGuard
  const addrs = await lookup(host, { all: true, verbatim: true });
  return addrs.length > 0 && addrs.every((a) => !isPrivateAddress(a.address));
};

/**
 * discover() with Node defaults: Do53Transport (system resolvers) and
 * nodeUrlGuard. Anything in `deps` overrides them.
 */
export function discover(
  domain: string,
  opts: DiscoverOptions = {},
  deps: Partial<DiscovererDeps> = {},
): Promise<DiscoveryResult> {
  return coreDiscover({ transport: new Do53Transport(), urlGuard: nodeUrlGuard, ...deps }, domain, opts);
}
