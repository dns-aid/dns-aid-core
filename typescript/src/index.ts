// Copyright 2024-2026 The DNS-AID Authors
// SPDX-License-Identifier: Apache-2.0

export * from "./types.js";
export * from "./names.js";
export { discover, PROBE_NAMES, selectServiceRdatas, type DiscovererDeps } from "./discover.js";
export { applyCapabilityDescriptor, capDigest, descriptorUrl, extractCapabilities, sanitizeCapabilities, MAX_CAP_DOCUMENT_BYTES } from "./capabilities.js";
export { buildAgentRecord, isLdhHostname, mandatoryIsSatisfied, rdataProtocol, normalizeBap, wellKnownUrl, isValidWellKnownPath, decodeWellKnown, svcbParamsAsText } from "./record.js";
export { verifyRecordSignature, svcbDigest, canonicalJson, sigParamsFromRecord, jwksUrls, defaultJwksFetcher, clearJwksCache, type JwksFetcher, type VerifySigResult } from "./sig.js";
export { defaultUrlGuard, isPrivateAddress, parseIpv6, safeFetchBytes, safeFetchJson, type UrlGuard, type SafeFetchOptions } from "./fetch.js";
export { enrichFromAgentCard, resolveMcpEndpoint, authTypeFromCard, descriptorPath, type AgentCard } from "./card.js";
export { decodeSvcbRdata, encodeSvcbRdata, decodeAlpn, encodeAlpn, decodePort, encodePort, SvcbDecodeError, type SvcbRdata } from "./svcb/wire.js";
export { parseSvcbPresentation, presentationToRdata } from "./svcb/presentation.js";
export { DNS_AID_KEYS, RFC9460_KEYS, keyNameToNumber, keyNumberToName, extractDnsAidParams } from "./svcb/params.js";
export { RRTYPE, decodeTxtRdata, type DnsTransport, type DnsResponse, type DnsAnswer, type RrType } from "./transport/types.js";
export { DohTransport, type DohOptions } from "./transport/doh.js";
// Do53Transport is Node-only; import from "@dns-aid/core/node".
