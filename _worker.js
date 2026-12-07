/**
 * WellKnownGuard — Edge Diagnostic API, Shareable Reports, SVG Badges & Cron Drift Watchdog
 * Runs on Cloudflare Pages (_worker.js) and Cloudflare Scheduled Workers (wellknownguard-cron).
 */

const USER_AGENT = "WellKnownGuard/1.0 (+https://wellknownguard.pages.dev/bot.html)";
const MAX_BODY_BYTES = 65536; // 64 KiB cap — prevents unbounded response buffering
const FETCH_TIMEOUT_MS = 6500;

// Structured JSON logging for Cloudflare Workers Observability
function logInfo(event, data = {}) {
  console.log(JSON.stringify({ level: "info", event, ts: new Date().toISOString(), ...data }));
}

function logError(event, err, data = {}) {
  console.error(
    JSON.stringify({
      level: "error",
      event,
      error: err instanceof Error ? err.message : String(err),
      ts: new Date().toISOString(),
      ...data
    })
  );
}

// Cryptographically random short IDs (never Math.random)
export function generateId(prefix = "wkg") {
  const alphabet = "23456789abcdefghjkmnpqrstuvwxyz";
  const bytes = new Uint8Array(10);
  crypto.getRandomValues(bytes);
  let slug = "";
  for (let i = 0; i < bytes.length; i++) {
    slug += alphabet[bytes[i] % alphabet.length];
  }
  return `${prefix}_${slug}`;
}

export async function sha256Hex(input) {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", data);
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

// Strict domain normalization & SSRF guard
const RESERVED_TLDS = new Set([
  "localhost",
  "local",
  "internal",
  "arpa",
  "onion",
  "invalid",
  "test",
  "home",
  "corp",
  "lan"
]);

export function normalizeAndValidateDomain(rawInput) {
  if (typeof rawInput !== "string") {
    return { ok: false, error: "Domain is required." };
  }
  let cleaned = rawInput.trim().toLowerCase();
  if (!cleaned) {
    return { ok: false, error: "Please enter a domain (e.g. stripe.com)." };
  }

  // Strip scheme/path if user pasted a full URL
  if (cleaned.includes("://")) {
    try {
      const parsed = new URL(cleaned);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return { ok: false, error: "Only HTTP/HTTPS domains are supported." };
      }
      if (parsed.port && parsed.port !== "80" && parsed.port !== "443") {
        return { ok: false, error: "Custom ports are not permitted." };
      }
      cleaned = parsed.hostname.toLowerCase();
    } catch {
      return { ok: false, error: "Invalid URL or domain syntax." };
    }
  } else {
    cleaned = cleaned.split("/")[0].split("?")[0].split("#")[0];
    if (cleaned.includes(":")) {
      return { ok: false, error: "Custom ports and IPv6 literals are not permitted." };
    }
  }

  cleaned = cleaned.replace(/\.$/, "");
  if (cleaned.startsWith("www.") && cleaned.split(".").length > 2) {
    cleaned = cleaned.slice(4);
  }

  if (cleaned.length < 4 || cleaned.length > 253) {
    return { ok: false, error: "Domain length must be between 4 and 253 characters." };
  }

  // Reject IPv4 addresses & numeric TLDs
  if (/^\d+\.\d+\.\d+\.\d+$/.test(cleaned) || /^\d+$/.test(cleaned.split(".").pop() || "")) {
    return { ok: false, error: "IP addresses are blocked; enter a public domain name." };
  }

  const labels = cleaned.split(".");
  if (labels.length < 2) {
    return { ok: false, error: "Enter a full public domain with a TLD (e.g. example.com)." };
  }

  const tld = labels[labels.length - 1];
  if (RESERVED_TLDS.has(tld) || tld.length < 2) {
    return { ok: false, error: `Reserved or non-public TLD (.${tld}) cannot be scanned.` };
  }

  const labelRegex = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
  for (const label of labels) {
    if (!labelRegex.test(label)) {
      return { ok: false, error: `Invalid domain label "${label}".` };
    }
  }

  return { ok: true, domain: cleaned };
}

export function validateWebhookUrl(rawUrl) {
  if (!rawUrl) return { ok: true, url: null };
  try {
    const u = new URL(String(rawUrl).trim());
    if (u.protocol !== "https:") {
      return { ok: false, error: "Webhook URL must use https://." };
    }
    const hostCheck = normalizeAndValidateDomain(u.hostname);
    if (!hostCheck.ok) {
      return { ok: false, error: "Webhook hostname must be a valid public domain." };
    }
    return { ok: true, url: u.toString() };
  } catch {
    return { ok: false, error: "Invalid webhook URL." };
  }
}

// Bounded streaming body reader — never buffers unbounded responses
export async function readBoundedText(response, maxBytes = MAX_BODY_BYTES) {
  if (!response || !response.body) {
    return { text: "", truncated: false, byteLength: 0 };
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        if (total + value.byteLength > maxBytes) {
          const allowed = maxBytes - total;
          if (allowed > 0) {
            chunks.push(value.subarray(0, allowed));
            total += allowed;
          }
          truncated = true;
          await reader.cancel();
          break;
        }
        chunks.push(value);
        total += value.byteLength;
      }
    }
  } catch {
    // Partial body read on upstream reset is tolerated
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return {
    text: new TextDecoder("utf-8", { fatal: false }).decode(merged),
    truncated,
    byteLength: total
  };
}

async function safeFetchEndpoint(url, { redirect = "follow", fetchImpl = fetch, timeoutMs = FETCH_TIMEOUT_MS } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const started = Date.now();
  try {
    const res = await fetchImpl(url, {
      method: "GET",
      redirect,
      signal: controller.signal,
      headers: {
        "User-Agent": USER_AGENT,
        "Accept": "text/plain, application/json, text/html;q=0.8, */*;q=0.5"
      }
    });
    const headersObj = {};
    res.headers.forEach((v, k) => {
      headersObj[k.toLowerCase()] = v;
    });
    const bodyInfo = redirect === "manual" && res.status >= 300 && res.status < 400
      ? { text: "", truncated: false, byteLength: 0 }
      : await readBoundedText(res, MAX_BODY_BYTES);
    return {
      ok: true,
      url,
      finalUrl: res.url || url,
      status: res.status,
      headers: headersObj,
      text: bodyInfo.text,
      truncated: bodyInfo.truncated,
      latencyMs: Date.now() - started
    };
  } catch (err) {
    return {
      ok: false,
      url,
      finalUrl: url,
      status: 0,
      headers: {},
      text: "",
      truncated: false,
      error: err instanceof Error ? err.message : String(err),
      latencyMs: Date.now() - started
    };
  } finally {
    clearTimeout(timer);
  }
}

async function queryDnsTxt(hostname, fetchImpl = fetch) {
  const dohUrl = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=TXT`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4000);
  try {
    const res = await fetchImpl(dohUrl, {
      headers: { Accept: "application/dns-json" },
      signal: controller.signal
    });
    if (!res.ok) return [];
    const { text } = await readBoundedText(res, 16384);
    const parsed = JSON.parse(text);
    const answers = Array.isArray(parsed.Answer) ? parsed.Answer : [];
    return answers
      .filter((a) => a.type === 16 && typeof a.data === "string")
      .map((a) => a.data.replace(/^"|"$/g, "").replace(/"\s*"/g, ""));
  } catch {
    return [];
  } finally {
    clearTimeout(timer);
  }
}

export function looksLikeHtmlSoft404(text, contentType = "") {
  const sample = (text || "").trimStart().slice(0, 512).toLowerCase();
  if (!sample) return false;
  if (
    sample.startsWith("<!doctype html") ||
    sample.startsWith("<html") ||
    sample.startsWith("<head") ||
    sample.includes("<body")
  ) {
    return true;
  }
  return contentType.toLowerCase().includes("text/html") && sample.startsWith("<");
}

// 1. RFC 9116 /.well-known/security.txt Analyzer
export function analyzeSecurityTxt(wellKnownRes, rootFallbackRes, nowMs = Date.now()) {
  let chosen = null;
  let locationUsed = "/.well-known/security.txt";

  if (wellKnownRes?.ok && wellKnownRes.status === 200 && !looksLikeHtmlSoft404(wellKnownRes.text, wellKnownRes.headers["content-type"])) {
    chosen = wellKnownRes;
  } else if (wellKnownRes?.ok && wellKnownRes.status === 200 && looksLikeHtmlSoft404(wellKnownRes.text, wellKnownRes.headers["content-type"])) {
    return {
      id: "security_txt",
      title: "RFC 9116 security.txt & Expiry",
      endpoint: "/.well-known/security.txt",
      status: "warning",
      summary: "SPA Soft-404 detected: /.well-known/security.txt returns HTTP 200 with HTML instead of plain text.",
      recommendation: "Configure static routing so /.well-known/security.txt serves text/plain (RFC 9116) or HTTP 404, never your SPA index.html.",
      expiresAt: null,
      daysUntilExpiry: null,
      details: { soft404: true, httpStatus: 200 }
    };
  } else if (rootFallbackRes?.ok && rootFallbackRes.status === 200 && !looksLikeHtmlSoft404(rootFallbackRes.text, rootFallbackRes.headers["content-type"])) {
    chosen = rootFallbackRes;
    locationUsed = "/security.txt";
  }

  if (!chosen || !chosen.text.trim()) {
    return {
      id: "security_txt",
      title: "RFC 9116 security.txt & Expiry",
      endpoint: "/.well-known/security.txt",
      status: "warning",
      summary: "No /.well-known/security.txt found (HTTP " + (wellKnownRes?.status || "unreachable") + ").",
      recommendation: "Publish /.well-known/security.txt with Contact: and Expires: fields to satisfy RFC 9116, SOC2, and NIS2 vulnerability disclosure hygiene.",
      expiresAt: null,
      daysUntilExpiry: null,
      details: { present: false, httpStatus: wellKnownRes?.status || 0 }
    };
  }

  const lines = chosen.text.split(/\r?\n/);
  const contacts = [];
  let expiresRaw = null;
  const canonicals = [];
  let hasPgp = false;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    if (line.startsWith("-----BEGIN PGP SIGNED MESSAGE-----")) {
      hasPgp = true;
      continue;
    }
    const colonIdx = line.indexOf(":");
    if (colonIdx === -1) continue;
    const key = line.slice(0, colonIdx).trim().toLowerCase();
    const val = line.slice(colonIdx + 1).trim();
    if (key === "contact" && val) contacts.push(val);
    if (key === "expires" && val && !expiresRaw) expiresRaw = val;
    if (key === "canonical" && val) canonicals.push(val);
  }

  if (contacts.length === 0 && !expiresRaw) {
    return {
      id: "security_txt",
      title: "RFC 9116 security.txt & Expiry",
      endpoint: locationUsed,
      status: "warning",
      summary: `Found ${locationUsed}, but neither Contact: nor Expires: directives could be parsed.`,
      recommendation: "Ensure /.well-known/security.txt follows RFC 9116 key-value syntax with mandatory Contact: and Expires: ISO-8601 fields.",
      expiresAt: null,
      daysUntilExpiry: null,
      details: { present: true, locationUsed, contactsCount: 0 }
    };
  }

  let expiresDate = expiresRaw ? new Date(expiresRaw) : null;
  if (expiresDate && Number.isNaN(expiresDate.getTime())) {
    expiresDate = null;
  }
  const daysUntilExpiry = expiresDate
    ? Math.floor((expiresDate.getTime() - nowMs) / 86400000)
    : null;

  const issues = [];
  let status = "pass";

  if (contacts.length === 0) {
    status = "critical";
    issues.push("Missing mandatory Contact: field");
  }
  if (!expiresRaw || !expiresDate) {
    status = status === "critical" ? "critical" : "warning";
    issues.push("Missing or invalid mandatory Expires: ISO-8601 timestamp (RFC 9116 §2.5.5)");
  } else if (daysUntilExpiry < 0) {
    status = "critical";
    issues.push(`EXPIRED ${Math.abs(daysUntilExpiry)} day(s) ago (${expiresDate.toISOString().slice(0, 10)})`);
  } else if (daysUntilExpiry <= 30) {
    if (status !== "critical") status = "warning";
    issues.push(`Expires soon in ${daysUntilExpiry} day(s) (${expiresDate.toISOString().slice(0, 10)})`);
  }

  if (locationUsed === "/security.txt") {
    if (status === "pass") status = "warning";
    issues.push("Served only at legacy /security.txt instead of /.well-known/security.txt");
  }

  const summary =
    status === "pass"
      ? `Valid RFC 9116 security.txt (${contacts.length} contact${contacts.length === 1 ? "" : "s"}, expires in ${daysUntilExpiry} days).`
      : `security.txt issue: ${issues.join("; ")}.`;

  return {
    id: "security_txt",
    title: "RFC 9116 security.txt & Expiry",
    endpoint: locationUsed,
    status,
    summary,
    recommendation:
      status === "pass"
        ? canonicals.length === 0
          ? "Optional hardening: add a Canonical: field and PGP signature."
          : "All mandatory RFC 9116 checks passed. Watchdog tracks expiry automatically."
        : "Update /.well-known/security.txt with an active Contact: URI and a future Expires: timestamp (6–12 months ahead).",
    expiresAt: expiresDate ? expiresDate.toISOString() : null,
    daysUntilExpiry,
    details: {
      present: true,
      locationUsed,
      contactsCount: contacts.length,
      canonicalsCount: canonicals.length,
      hasPgp,
      expiresAt: expiresDate ? expiresDate.toISOString() : expiresRaw
    }
  };
}

// 2. Crawl, Indexability (noindex) & Sitemap Analyzer
export function analyzeRobotsAndIndexability(homepageRes, robotsRes, sitemapRes) {
  const issues = [];
  let status = "pass";

  if (!homepageRes?.ok || homepageRes.status === 0) {
    return {
      id: "indexability",
      title: "Indexability, robots.txt & Sitemap Guard",
      endpoint: "/robots.txt & /",
      status: "critical",
      summary: `Homepage is unreachable over HTTPS (${homepageRes?.error || "connection failed"}).`,
      recommendation: "Verify DNS resolution, TLS certificate, and origin availability on port 443.",
      details: { reachable: false }
    };
  }

  // Check X-Robots-Tag HTTP header
  const xRobots = (homepageRes.headers["x-robots-tag"] || "").toLowerCase();
  if (/\b(noindex|none)\b/.test(xRobots)) {
    status = "critical";
    issues.push(`HTTP header X-Robots-Tag contains "${homepageRes.headers["x-robots-tag"]}"`);
  }

  // Check <meta name="robots|googlebot">
  const htmlHead = (homepageRes.text || "").slice(0, 32768);
  const metaRegex = /<meta\b[^>]*>/gi;
  let match;
  while ((match = metaRegex.exec(htmlHead)) !== null) {
    const tag = match[0];
    const nameMatch = tag.match(/\bname\s*=\s*["']?([^"'\s>]+)/i);
    const contentMatch = tag.match(/\bcontent\s*=\s*["']([^"']+)["']/i);
    if (nameMatch && contentMatch) {
      const mName = nameMatch[1].toLowerCase();
      const mContent = contentMatch[1].toLowerCase();
      if ((mName === "robots" || mName === "googlebot") && /\b(noindex|none)\b/.test(mContent)) {
        status = "critical";
        issues.push(`<meta name="${mName}"> has "${mContent}" on homepage`);
      }
    }
  }

  // Parse /robots.txt
  let robotsPresent = false;
  let blocksAll = false;
  let sitemapsDeclared = [];
  const aiBotsBlocked = [];

  if (robotsRes?.ok && robotsRes.status === 200) {
    if (looksLikeHtmlSoft404(robotsRes.text, robotsRes.headers["content-type"])) {
      if (status !== "critical") status = "warning";
      issues.push("/robots.txt returns HTTP 200 with HTML (SPA soft-404)");
    } else {
      robotsPresent = true;
      let currentAgents = [];
      let wildcardDisallowsRoot = false;
      let wildcardAllowsRoot = false;

      for (const raw of robotsRes.text.split(/\r?\n/)) {
        const clean = raw.split("#")[0].trim();
        if (!clean) {
          currentAgents = [];
          continue;
        }
        const idx = clean.indexOf(":");
        if (idx === -1) continue;
        const field = clean.slice(0, idx).trim().toLowerCase();
        const value = clean.slice(idx + 1).trim();

        if (field === "user-agent") {
          currentAgents.push(value.toLowerCase());
        } else if (field === "sitemap" && value) {
          sitemapsDeclared.push(value);
        } else if (field === "disallow") {
          for (const agent of currentAgents) {
            if ((agent === "*" || agent === "googlebot") && value === "/") {
              wildcardDisallowsRoot = true;
            }
            if (["gptbot", "claudebot", "perplexitybot", "google-extended", "oai-searchbot"].includes(agent) && value === "/") {
              if (!aiBotsBlocked.includes(agent)) aiBotsBlocked.push(agent);
            }
          }
        } else if (field === "allow") {
          for (const agent of currentAgents) {
            if ((agent === "*" || agent === "googlebot") && value === "/") {
              wildcardAllowsRoot = true;
            }
          }
        }
      }

      if (wildcardDisallowsRoot && !wildcardAllowsRoot) {
        blocksAll = true;
        status = "critical";
        issues.push("robots.txt blocks entire site (Disallow: / for * or Googlebot)");
      }
    }
  } else {
    if (status === "pass") status = "warning";
    issues.push("/robots.txt missing (HTTP " + (robotsRes?.status || 0) + ")");
  }

  // Check /sitemap.xml
  let sitemapValid = false;
  if (sitemapRes?.ok && sitemapRes.status === 200) {
    const trimmed = sitemapRes.text.trimStart().slice(0, 600).toLowerCase();
    if (trimmed.includes("<urlset") || trimmed.includes("<sitemapindex")) {
      sitemapValid = true;
    } else if (looksLikeHtmlSoft404(sitemapRes.text, sitemapRes.headers["content-type"])) {
      if (status === "pass") status = "warning";
      issues.push("/sitemap.xml returns HTML soft-404 instead of XML");
    }
  } else if (sitemapsDeclared.length === 0) {
    if (status === "pass") status = "warning";
    issues.push("No /sitemap.xml found and no Sitemap: directive in robots.txt");
  }

  const summary =
    status === "pass"
      ? `Indexable (no accidental noindex or Disallow: /)${sitemapValid || sitemapsDeclared.length ? ", sitemap verified" : ""}.`
      : issues.join("; ") + ".";

  return {
    id: "indexability",
    title: "Indexability, robots.txt & Sitemap Guard",
    endpoint: "/robots.txt & /sitemap.xml",
    status,
    summary,
    recommendation:
      status === "critical"
        ? "URGENT: Remove accidental staging noindex or Disallow: / rule immediately to prevent search de-indexing."
        : status === "warning"
          ? "Publish a clean plain-text /robots.txt referencing a valid XML sitemap."
          : "Crawl & indexability directives look healthy.",
    details: {
      robotsPresent,
      blocksAll,
      sitemapValid,
      sitemapsDeclaredCount: sitemapsDeclared.length,
      aiBotsBlocked
    }
  };
}

// 3. Mobile Deep Links Analyzer (iOS Universal Links AASA & Android App Links)
export function analyzeDeepLinks(aasaRes, assetLinksRes) {
  const issues = [];
  let status = "info";
  const details = { iosConfigured: false, androidConfigured: false };

  // Check Apple AASA (/.well-known/apple-app-site-association)
  if (aasaRes?.ok) {
    if (aasaRes.status >= 300 && aasaRes.status < 400) {
      status = "critical";
      issues.push(
        `iOS apple-app-site-association returns HTTP ${aasaRes.status} redirect (Apple strictly forbids redirects on AASA — Universal Links will fail!)`
      );
    } else if (aasaRes.status === 200) {
      if (looksLikeHtmlSoft404(aasaRes.text, aasaRes.headers["content-type"])) {
        status = "warning";
        issues.push("iOS apple-app-site-association returns HTTP 200 HTML soft-404 instead of JSON/404");
      } else {
        details.iosConfigured = true;
        try {
          const parsed = JSON.parse(aasaRes.text);
          const hasSection = Boolean(parsed.applinks || parsed.webcredentials || parsed.appclips);
          const ct = (aasaRes.headers["content-type"] || "").toLowerCase();
          if (!hasSection) {
            status = "warning";
            issues.push("iOS AASA JSON parsed, but missing applinks/webcredentials/appclips keys");
          } else if (!ct.includes("json")) {
            status = "warning";
            issues.push(`iOS AASA served with Content-Type "${ct || "empty"}" instead of application/json`);
          } else if (status === "info") {
            status = "pass";
          }
        } catch {
          status = "critical";
          issues.push("iOS apple-app-site-association returned HTTP 200 with invalid JSON");
        }
      }
    }
  }

  // Check Android App Links (/.well-known/assetlinks.json)
  if (assetLinksRes?.ok) {
    if (assetLinksRes.status >= 300 && assetLinksRes.status < 400) {
      status = status === "critical" ? "critical" : "warning";
      issues.push(`Android assetlinks.json returns HTTP ${assetLinksRes.status} redirect (must serve 200 directly)`);
    } else if (assetLinksRes.status === 200) {
      if (looksLikeHtmlSoft404(assetLinksRes.text, assetLinksRes.headers["content-type"])) {
        if (status !== "critical") status = "warning";
        issues.push("Android assetlinks.json returns HTTP 200 HTML soft-404 instead of JSON/404");
      } else {
        details.androidConfigured = true;
        try {
          const parsed = JSON.parse(assetLinksRes.text);
          if (!Array.isArray(parsed) || parsed.length === 0) {
            if (status !== "critical") status = "warning";
            issues.push("Android assetlinks.json must be a non-empty JSON statement array");
          } else if (status === "info") {
            status = "pass";
          }
        } catch {
          status = "critical";
          issues.push("Android assetlinks.json returned HTTP 200 with invalid JSON");
        }
      }
    }
  }

  if (status === "info") {
    return {
      id: "deep_links",
      title: "Mobile Deep Links (AASA & assetlinks.json)",
      endpoint: "/.well-known/apple-app-site-association",
      status: "pass",
      summary: "Clean 404 on mobile deep-link manifests (no broken redirects or SPA HTML soft-404 traps).",
      recommendation: "If you launch an iOS or Android app, validate zero-redirect application/json headers before release.",
      details
    };
  }

  const configuredLabels = [
    details.iosConfigured ? "iOS Universal Links" : null,
    details.androidConfigured ? "Android App Links" : null
  ].filter(Boolean);

  return {
    id: "deep_links",
    title: "Mobile Deep Links (AASA & assetlinks.json)",
    endpoint: "/.well-known/apple-app-site-association & assetlinks.json",
    status,
    summary:
      status === "pass"
        ? `Valid zero-redirect JSON manifests for ${configuredLabels.join(" + ")}.`
        : issues.join("; ") + ".",
    recommendation:
      status === "pass"
        ? "Deep-link association files serve direct HTTP 200 application/json without redirects."
        : "Serve AASA and assetlinks.json directly with HTTP 200 application/json (no 301/302 redirects and never SPA index.html).",
    details
  };
}

// 4. Email Transport Security (MTA-STS, TLS-RPT & DMARC)
export function analyzeEmailTls(mtaStsPolicyRes, mtaStsTxtRecords, tlsRptTxtRecords, dmarcTxtRecords) {
  const issues = [];
  let status = "pass";

  const dmarcRecord = (dmarcTxtRecords || []).find((r) => r.toLowerCase().startsWith("v=dmarc1"));
  const mtaStsDns = (mtaStsTxtRecords || []).find((r) => r.toLowerCase().startsWith("v=stsv1"));
  const tlsRptDns = (tlsRptTxtRecords || []).find((r) => r.toLowerCase().startsWith("v=tlsrptv1"));

  let dmarcPolicy = null;
  if (!dmarcRecord) {
    status = "warning";
    issues.push("No _dmarc DNS TXT record found");
  } else {
    const pMatch = dmarcRecord.match(/\bp\s*=\s*([a-z]+)/i);
    dmarcPolicy = pMatch ? pMatch[1].toLowerCase() : "unknown";
    if (dmarcPolicy === "none") {
      status = "warning";
      issues.push("DMARC policy is p=none (monitoring only — spoofing not blocked)");
    }
  }

  let mtaStsMode = null;
  const policyReachable =
    mtaStsPolicyRes?.ok &&
    mtaStsPolicyRes.status === 200 &&
    !looksLikeHtmlSoft404(mtaStsPolicyRes.text, mtaStsPolicyRes.headers["content-type"]);

  if (mtaStsDns && !policyReachable) {
    status = "critical";
    issues.push(
      "_mta-sts DNS TXT exists, but https://mta-sts.<domain>/.well-known/mta-sts.txt is unreachable or invalid!"
    );
  } else if (!mtaStsDns && policyReachable) {
    if (status !== "critical") status = "warning";
    issues.push("mta-sts.txt policy file is hosted, but _mta-sts DNS TXT record is missing");
  } else if (mtaStsDns && policyReachable) {
    const modeMatch = mtaStsPolicyRes.text.match(/^mode\s*:\s*(\S+)/im);
    const hasMx = /^mx\s*:\s*\S+/im.test(mtaStsPolicyRes.text);
    mtaStsMode = modeMatch ? modeMatch[1].toLowerCase() : "missing";
    if (!hasMx) {
      status = "critical";
      issues.push("mta-sts.txt is missing required mx: host directives");
    } else if (mtaStsMode !== "enforce") {
      if (status === "pass") status = "warning";
      issues.push(`MTA-STS policy mode is "${mtaStsMode}" (not enforce)`);
    }
  } else {
    if (status === "pass") status = "warning";
    issues.push("MTA-STS inbound email TLS policy not configured");
  }

  return {
    id: "email_tls",
    title: "Email Transport Security (MTA-STS & DMARC)",
    endpoint: "_mta-sts DNS & /.well-known/mta-sts.txt",
    status,
    summary:
      status === "pass"
        ? `DMARC (${dmarcPolicy}) + MTA-STS (${mtaStsMode})${tlsRptDns ? " + TLS-RPT" : ""} active and aligned.`
        : issues.join("; ") + ".",
    recommendation:
      status === "critical"
        ? "Fix broken mta-sts.txt HTTPS endpoint or remove stale _mta-sts DNS record to prevent inbound mail TLS failures."
        : status === "warning"
          ? "Deploy MTA-STS (mode: enforce) and DMARC (p=quarantine or p=reject) — use our free MTA-STS Generator."
          : "Inbound email TLS and DMARC enforcement look solid.",
    details: {
      hasDmarc: Boolean(dmarcRecord),
      dmarcPolicy,
      hasMtaStsDns: Boolean(mtaStsDns),
      mtaStsPolicyReachable: Boolean(policyReachable),
      mtaStsMode,
      hasTlsRpt: Boolean(tlsRptDns)
    }
  };
}

// 5. AI Manifest (/llms.txt) Analyzer
export function analyzeLlmsTxt(llmsRes) {
  if (llmsRes?.ok && llmsRes.status === 200) {
    if (looksLikeHtmlSoft404(llmsRes.text, llmsRes.headers["content-type"])) {
      return {
        id: "llms_txt",
        title: "AI Discovery Manifest (/llms.txt)",
        endpoint: "/llms.txt",
        status: "warning",
        summary: "SPA Soft-404: /llms.txt returns HTTP 200 with HTML instead of Markdown.",
        recommendation: "Exclude /llms.txt from client-side catch-all routing so AI agents receive clean Markdown or a real 404.",
        details: { present: false, soft404: true }
      };
    }
    const trimmed = llmsRes.text.trim();
    const hasHeading = /^#\s+\S+/m.test(trimmed);
    return {
      id: "llms_txt",
      title: "AI Discovery Manifest (/llms.txt)",
      endpoint: "/llms.txt",
      status: hasHeading ? "pass" : "warning",
      summary: hasHeading
        ? `Valid /llms.txt Markdown manifest found (${trimmed.length} chars).`
        : "/llms.txt returned 200, but lacks the standard top-level Markdown `# Title` header.",
      recommendation: hasHeading
        ? "WellKnownGuard tracks /llms.txt changes across deploys."
        : "Start /llms.txt with `# Project Name` followed by a `> Summary` blockquote per the llms.txt spec.",
      details: { present: true, soft404: false, length: trimmed.length, hasHeading }
    };
  }

  return {
    id: "llms_txt",
    title: "AI Discovery Manifest (/llms.txt)",
    endpoint: "/llms.txt",
    status: "pass",
    summary: "No /llms.txt published (clean HTTP " + (llmsRes?.status || 404) + ", no HTML soft-404 trap).",
    recommendation: "Optional: add a curated /llms.txt Markdown index if you want coding & search agents to navigate your docs cleanly.",
    details: { present: false, soft404: false }
  };
}

// 6. Publisher Authorization (/ads.txt & /app-ads.txt) Soft-404 & Syntax Guard
export function analyzeAdsTxt(adsRes, appAdsRes) {
  const issues = [];
  let status = "pass";
  let adsConfigured = false;
  let appAdsConfigured = false;

  for (const [label, res] of [
    ["/ads.txt", adsRes],
    ["/app-ads.txt", appAdsRes]
  ]) {
    if (!res?.ok || res.status !== 200) continue;
    if (looksLikeHtmlSoft404(res.text, res.headers["content-type"])) {
      status = "warning";
      issues.push(`${label} returns HTTP 200 HTML soft-404 (triggers Google AdSense/AdX crawler errors)`);
      continue;
    }
    const validLines = res.text
      .split(/\r?\n/)
      .map((l) => l.split("#")[0].trim())
      .filter(Boolean)
      .filter((l) => /\b(DIRECT|RESELLER)\b/i.test(l) || /^[a-z0-9_.-]+\s*=/i.test(l));

    if (res.text.trim().length > 0 && validLines.length === 0) {
      status = "warning";
      issues.push(`${label} returns HTTP 200 text, but contains zero valid DIRECT/RESELLER IAB records`);
    } else if (validLines.length > 0) {
      if (label === "/ads.txt") adsConfigured = true;
      if (label === "/app-ads.txt") appAdsConfigured = true;
    }
  }

  return {
    id: "ads_txt",
    title: "IAB Publisher Manifests (ads.txt & app-ads.txt)",
    endpoint: "/ads.txt & /app-ads.txt",
    status,
    summary:
      status !== "pass"
        ? issues.join("; ") + "."
        : adsConfigured || appAdsConfigured
          ? `Valid IAB seller records in ${[adsConfigured ? "ads.txt" : null, appAdsConfigured ? "app-ads.txt" : null].filter(Boolean).join(" & ")}.`
          : "Clean 404 on ads.txt/app-ads.txt (no accidental HTML soft-404 responses).",
    recommendation:
      status === "pass"
        ? "No malformed seller records or soft-404 routing leaks detected."
        : "Return real HTTP 404 when unused, or serve plain-text IAB DIRECT/RESELLER lines.",
    details: { adsConfigured, appAdsConfigured }
  };
}

// 7. HTTPS, HSTS & Staging Canonical Leak Analyzer
export function analyzeTransportAndCanonical(homepageRes, domain) {
  if (!homepageRes?.ok || homepageRes.status === 0) {
    return {
      id: "transport_canonical",
      title: "HTTPS, HSTS & Canonical Hygiene",
      endpoint: "/",
      status: "critical",
      summary: "HTTPS connection to origin failed.",
      recommendation: "Restore valid TLS and HTTPS origin connectivity.",
      details: {}
    };
  }

  const issues = [];
  let status = "pass";

  const hsts = homepageRes.headers["strict-transport-security"] || "";
  const maxAgeMatch = hsts.match(/max-age\s*=\s*(\d+)/i);
  const hstsMaxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;

  if (!hsts) {
    status = "warning";
    issues.push("Missing Strict-Transport-Security (HSTS) header");
  } else if (hstsMaxAge < 86400) {
    status = "warning";
    issues.push(`Weak HSTS max-age (${hstsMaxAge}s — recommend >= 31536000)`);
  }

  // Detect staging/preview canonical URL leak on production homepage!
  const htmlHead = (homepageRes.text || "").slice(0, 32768);
  const canonicalMatch =
    htmlHead.match(/<link\b[^>]*rel\s*=\s*["']canonical["'][^>]*href\s*=\s*["']([^"']+)["']/i) ||
    htmlHead.match(/<link\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*rel\s*=\s*["']canonical["']/i);

  let canonicalUrl = canonicalMatch ? canonicalMatch[1].trim() : null;
  if (canonicalUrl) {
    try {
      const resolved = new URL(canonicalUrl, `https://${domain}/`);
      const cHost = resolved.hostname.toLowerCase().replace(/^www\./, "");
      if (
        cHost !== domain &&
        (cHost.includes("staging") ||
          cHost.includes("localhost") ||
          cHost.endsWith(".vercel.app") ||
          cHost.endsWith(".webflow.io") ||
          cHost.endsWith(".netlify.app") ||
          (cHost.endsWith(".pages.dev") && !domain.endsWith(".pages.dev")))
      ) {
        status = "critical";
        issues.push(`Staging canonical leak! <link rel="canonical"> points to "${resolved.hostname}" instead of "${domain}"`);
      } else if (resolved.protocol === "http:") {
        status = "warning";
        issues.push(`Canonical tag points to insecure http:// (${canonicalUrl})`);
      }
    } catch {
      status = "warning";
      issues.push(`Malformed <link rel="canonical"> href "${canonicalUrl}"`);
    }
  }

  return {
    id: "transport_canonical",
    title: "HTTPS, HSTS & Canonical Hygiene",
    endpoint: "/",
    status,
    summary:
      status === "pass"
        ? `HTTPS enforced with HSTS (max-age=${hstsMaxAge})${canonicalUrl ? " and clean canonical URL" : ""}.`
        : issues.join("; ") + ".",
    recommendation:
      status === "critical"
        ? "Update your production <link rel='canonical'> environment variable so Google does not de-index your primary domain."
        : status === "warning"
          ? "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` at your CDN/edge."
          : "Transport security and canonical tags look clean.",
    details: { hasHsts: Boolean(hsts), hstsMaxAge, canonicalUrl }
  };
}

export function computeOverallGrade(checks) {
  let score = 100;
  let criticalCount = 0;
  let warningCount = 0;
  let passCount = 0;

  for (const c of checks) {
    if (c.status === "critical") {
      criticalCount++;
      score -= 28;
    } else if (c.status === "warning") {
      warningCount++;
      score -= 9;
    } else {
      passCount++;
    }
  }

  score = Math.max(5, Math.min(100, score));
  let grade = "A+";
  if (criticalCount > 0 && score > 69) score = 68;
  if (score >= 96) grade = "A+";
  else if (score >= 88) grade = "A";
  else if (score >= 76) grade = "B";
  else if (score >= 62) grade = "C";
  else if (score >= 45) grade = "D";
  else grade = "F";

  return { score, grade, criticalCount, warningCount, passCount };
}

export async function scanDomain(domain, { fetchImpl = fetch, nowMs = Date.now() } = {}) {
  const startedAt = Date.now();
  const [
    homepageRes,
    robotsRes,
    sitemapRes,
    secWellKnownRes,
    secRootRes,
    aasaRes,
    assetLinksRes,
    mtaStsPolicyRes,
    llmsRes,
    adsRes,
    appAdsRes,
    mtaStsTxt,
    tlsRptTxt,
    dmarcTxt
  ] = await Promise.all([
    safeFetchEndpoint(`https://${domain}/`, { fetchImpl }),
    safeFetchEndpoint(`https://${domain}/robots.txt`, { fetchImpl }),
    safeFetchEndpoint(`https://${domain}/sitemap.xml`, { fetchImpl }),
    safeFetchEndpoint(`https://${domain}/.well-known/security.txt`, { fetchImpl }),
    safeFetchEndpoint(`https://${domain}/security.txt`, { fetchImpl }),
    safeFetchEndpoint(`https://${domain}/.well-known/apple-app-site-association`, { redirect: "manual", fetchImpl }),
    safeFetchEndpoint(`https://${domain}/.well-known/assetlinks.json`, { redirect: "manual", fetchImpl }),
    safeFetchEndpoint(`https://mta-sts.${domain}/.well-known/mta-sts.txt`, { fetchImpl }),
    safeFetchEndpoint(`https://${domain}/llms.txt`, { fetchImpl }),
    safeFetchEndpoint(`https://${domain}/ads.txt`, { fetchImpl }),
    safeFetchEndpoint(`https://${domain}/app-ads.txt`, { fetchImpl }),
    queryDnsTxt(`_mta-sts.${domain}`, fetchImpl),
    queryDnsTxt(`_smtp._tls.${domain}`, fetchImpl),
    queryDnsTxt(`_dmarc.${domain}`, fetchImpl)
  ]);

  const securityCheck = analyzeSecurityTxt(secWellKnownRes, secRootRes, nowMs);
  const indexabilityCheck = analyzeRobotsAndIndexability(homepageRes, robotsRes, sitemapRes);
  const deepLinksCheck = analyzeDeepLinks(aasaRes, assetLinksRes);
  const emailTlsCheck = analyzeEmailTls(mtaStsPolicyRes, mtaStsTxt, tlsRptTxt, dmarcTxt);
  const llmsCheck = analyzeLlmsTxt(llmsRes);
  const adsCheck = analyzeAdsTxt(adsRes, appAdsRes);
  const transportCheck = analyzeTransportAndCanonical(homepageRes, domain);

  const checks = [
    securityCheck,
    indexabilityCheck,
    deepLinksCheck,
    emailTlsCheck,
    llmsCheck,
    adsCheck,
    transportCheck
  ];

  const { score, grade, criticalCount, warningCount, passCount } = computeOverallGrade(checks);

  // Normalized drift fingerprint (captures status + structural details so timestamps don't cause false drift)
  const normalizedState = checks.map((c) => ({
    id: c.id,
    status: c.status,
    details: { ...c.details, expiresAt: c.expiresAt }
  }));
  const fingerprint = (await sha256Hex(JSON.stringify(normalizedState))).slice(0, 24);

  return {
    domain,
    score,
    grade,
    criticalCount,
    warningCount,
    passCount,
    fingerprint,
    securityTxtExpiresAt: securityCheck.expiresAt || null,
    durationMs: Date.now() - startedAt,
    scannedAt: new Date(nowMs).toISOString(),
    checks
  };
}

export function renderBadgeSvg(domain, grade, score) {
  const safeDomain = escapeXml(domain.slice(0, 32));
  const rightText = grade ? `${grade} · ${score}/100` : "audit now";
  const colorMap = {
    "A+": "#10b981",
    A: "#10b981",
    B: "#3b82f6",
    C: "#f59e0b",
    D: "#f97316",
    F: "#ef4444"
  };
  const badgeColor = colorMap[grade] || "#64748b";
  const leftLabel = `WellKnownGuard · ${safeDomain}`;
  const leftWidth = Math.max(145, leftLabel.length * 6.4 + 18);
  const rightWidth = Math.max(76, rightText.length * 6.8 + 18);
  const totalWidth = Math.round(leftWidth + rightWidth);

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="20" role="img" aria-label="${leftLabel}: ${rightText}">
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r"><rect width="${totalWidth}" height="20" rx="4" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="${Math.round(leftWidth)}" height="20" fill="#0f172a"/>
    <rect x="${Math.round(leftWidth)}" width="${Math.round(rightWidth)}" height="20" fill="${badgeColor}"/>
    <rect width="${totalWidth}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family=" ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif" text-rendering="geometricPrecision" font-size="11">
    <text x="${Math.round(leftWidth / 2)}" y="14" font-weight="600">${leftLabel}</text>
    <text x="${Math.round(leftWidth + rightWidth / 2)}" y="14" font-weight="700">${escapeXml(rightText)}</text>
  </g>
</svg>`;
}

function escapeXml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders
    }
  });
}

async function persistScan(db, scanResult, source = "web") {
  const id = generateId("wkg");
  if (db) {
    await db
      .prepare(
        `INSERT INTO scans (id, domain, score, grade, critical_count, warning_count, pass_count, fingerprint, security_txt_expires_at, summary_json, source, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)`
      )
      .bind(
        id,
        scanResult.domain,
        scanResult.score,
        scanResult.grade,
        scanResult.criticalCount,
        scanResult.warningCount,
        scanResult.passCount,
        scanResult.fingerprint,
        scanResult.securityTxtExpiresAt,
        JSON.stringify(scanResult),
        source,
        scanResult.scannedAt
      )
      .run();
  }
  return id;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const { pathname } = url;

    try {
      // Shareable report URL (/r/wkg_xxx) -> dynamic OG meta tags for Slack/GitHub/Linear unfurling!
      if (pathname.startsWith("/r/") && request.method === "GET") {
        const reportId = pathname.slice(3).replace(/\/$/, "");
        let ogTitle = "WellKnownGuard — Domain .well-known & Silent Regression Audit";
        let ogDesc = "Inspect security.txt expiry, Universal Links AASA, MTA-STS, llms.txt, and accidental noindex regressions.";

        if (env?.DB && /^wkg_[a-z0-9]{6,20}$/.test(reportId)) {
          const row = await env.DB.prepare(
            "SELECT domain, score, grade, critical_count, warning_count FROM scans WHERE id = ?1"
          )
            .bind(reportId)
            .first();
          if (row) {
            ogTitle = `${row.domain} — Grade ${row.grade} (${row.score}/100) · WellKnownGuard Audit`;
            ogDesc = `${row.critical_count} Critical, ${row.warning_count} Warning across .well-known/security.txt, robots/noindex, AASA deep links, MTA-STS & llms.txt.`;
          }
        }

        if (env?.ASSETS) {
          const assetReq = new Request(new URL("/index.html", url.origin).toString(), request);
          const assetRes = await env.ASSETS.fetch(assetReq);
          const { text: html } = await readBoundedText(assetRes, 131072);
          const injected = html
            .replace(/<title>[^<]*<\/title>/i, `<title>${escapeXml(ogTitle)}</title>`)
            .replace(
              "</head>",
              `  <meta property="og:title" content="${escapeXml(ogTitle)}">\n  <meta property="og:description" content="${escapeXml(ogDesc)}">\n  <meta name="twitter:card" content="summary">\n  <script>window.__INITIAL_REPORT_ID__=${JSON.stringify(reportId)};</script>\n</head>`
            );
          return new Response(injected, {
            status: 200,
            headers: { "Content-Type": "text/html; charset=utf-8" }
          });
        }
        return Response.redirect(`${url.origin}/?report=${encodeURIComponent(reportId)}`, 302);
      }

      // Live SVG Badge (/api/badge/example.com.svg)
      if (pathname.startsWith("/api/badge/") && request.method === "GET") {
        const rawBadge = decodeURIComponent(pathname.slice("/api/badge/".length)).replace(/\.svg$/i, "");
        const check = normalizeAndValidateDomain(rawBadge);
        if (!check.ok) {
          return new Response(renderBadgeSvg("invalid", null, null), {
            status: 400,
            headers: { "Content-Type": "image/svg+xml; charset=utf-8" }
          });
        }
        let row = null;
        if (env?.DB) {
          row = await env.DB.prepare(
            "SELECT score, grade FROM scans WHERE domain = ?1 ORDER BY created_at DESC LIMIT 1"
          )
            .bind(check.domain)
            .first();
        }
        const svg = renderBadgeSvg(check.domain, row?.grade || null, row?.score ?? null);
        return new Response(svg, {
          status: 200,
          headers: {
            "Content-Type": "image/svg+xml; charset=utf-8",
            "Cache-Control": "public, max-age=600"
          }
        });
      }

      // POST /api/scan — Execute live 7-point edge scan & store shareable report
      if (pathname === "/api/scan" && request.method === "POST") {
        const { text: rawBody } = await readBoundedText(request, 8192);
        let payload = {};
        try {
          payload = JSON.parse(rawBody || "{}");
        } catch {
          return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
        }

        const validated = normalizeAndValidateDomain(payload.domain);
        if (!validated.ok) {
          return jsonResponse({ ok: false, error: validated.error }, 400);
        }

        const scanResult = await scanDomain(validated.domain);
        const reportId = await persistScan(env?.DB, scanResult, "web");

        logInfo("domain_scanned", {
          domain: validated.domain,
          reportId,
          score: scanResult.score,
          grade: scanResult.grade,
          criticalCount: scanResult.criticalCount,
          durationMs: scanResult.durationMs
        });

        return jsonResponse({
          ok: true,
          reportId,
          shareUrl: `${url.origin}/r/${reportId}`,
          badgeUrl: `${url.origin}/api/badge/${validated.domain}.svg`,
          report: scanResult
        });
      }

      // GET /api/report/:id — Retrieve stored report
      if (pathname.startsWith("/api/report/") && request.method === "GET") {
        const reportId = pathname.slice("/api/report/".length).trim();
        if (!env?.DB || !/^wkg_[a-z0-9]{6,20}$/.test(reportId)) {
          return jsonResponse({ ok: false, error: "Report not found." }, 404);
        }
        const row = await env.DB.prepare("SELECT id, summary_json, created_at FROM scans WHERE id = ?1")
          .bind(reportId)
          .first();
        if (!row) {
          return jsonResponse({ ok: false, error: "Report not found." }, 404);
        }
        const report = JSON.parse(row.summary_json);
        return jsonResponse({
          ok: true,
          reportId: row.id,
          shareUrl: `${url.origin}/r/${row.id}`,
          badgeUrl: `${url.origin}/api/badge/${report.domain}.svg`,
          report
        });
      }

      // GET /api/recent — Recent distinct audited domains for social proof / quick examples
      if (pathname === "/api/recent" && request.method === "GET") {
        if (!env?.DB) return jsonResponse({ ok: true, items: [] });
        const { results } = await env.DB.prepare(
          `SELECT id, domain, score, grade, critical_count, warning_count, created_at
           FROM scans
           WHERE id IN (SELECT MAX(id) FROM scans GROUP BY domain)
           ORDER BY created_at DESC
           LIMIT 8`
        ).all();
        return jsonResponse({ ok: true, items: results || [] });
      }

      // POST /api/monitors — Subscribe a domain to 6-hourly Cron Drift & Expiry Monitoring (1 free domain)
      if (pathname === "/api/monitors" && request.method === "POST") {
        const { text: rawBody } = await readBoundedText(request, 8192);
        let payload = {};
        try {
          payload = JSON.parse(rawBody || "{}");
        } catch {
          return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
        }

        const validated = normalizeAndValidateDomain(payload.domain);
        if (!validated.ok) return jsonResponse({ ok: false, error: validated.error }, 400);

        const email = String(payload.email || "").trim().toLowerCase();
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || email.length > 180) {
          return jsonResponse({ ok: false, error: "Enter a valid work email address." }, 400);
        }

        const webhookCheck = validateWebhookUrl(payload.webhookUrl);
        if (!webhookCheck.ok) return jsonResponse({ ok: false, error: webhookCheck.error }, 400);

        if (!env?.DB) {
          return jsonResponse({ ok: false, error: "Database binding unavailable." }, 503);
        }

        // Enforce Free Tier limit (1 active domain per email; prompt Pro upgrade for 2+)
        const existingForEmail = await env.DB.prepare(
          "SELECT id, domain FROM monitors WHERE email = ?1 AND status = 'active'"
        )
          .bind(email)
          .all();
        const activeDomains = existingForEmail.results || [];
        const alreadyWatchingThis = activeDomains.find((m) => m.domain === validated.domain);

        if (!alreadyWatchingThis && activeDomains.length >= 1) {
          return jsonResponse(
            {
              ok: false,
              code: "FREE_LIMIT_REACHED",
              error: `Free Watchdog covers 1 domain (${activeDomains[0].domain}). Upgrade to Pro ($9/mo) to monitor up to 15 domains.`
            },
            402
          );
        }

        // Lookup latest scan or run fresh baseline scan
        let latestScan = await env.DB.prepare(
          "SELECT id, score, grade, fingerprint FROM scans WHERE domain = ?1 ORDER BY created_at DESC LIMIT 1"
        )
          .bind(validated.domain)
          .first();

        if (!latestScan) {
          const fresh = await scanDomain(validated.domain);
          const scanId = await persistScan(env.DB, fresh, "web");
          latestScan = {
            id: scanId,
            score: fresh.score,
            grade: fresh.grade,
            fingerprint: fresh.fingerprint
          };
        }

        const nowIso = new Date().toISOString();
        const monitorId = alreadyWatchingThis ? alreadyWatchingThis.id : generateId("mon");

        if (alreadyWatchingThis) {
          await env.DB.prepare(
            `UPDATE monitors
             SET webhook_url = ?1, last_scan_id = ?2, last_fingerprint = ?3, last_score = ?4, last_grade = ?5, last_checked_at = ?6
             WHERE id = ?7`
          )
            .bind(
              webhookCheck.url,
              latestScan.id,
              latestScan.fingerprint,
              latestScan.score,
              latestScan.grade,
              nowIso,
              monitorId
            )
            .run();
        } else {
          await env.DB.prepare(
            `INSERT INTO monitors (id, domain, email, webhook_url, plan, status, last_scan_id, last_fingerprint, last_score, last_grade, last_checked_at, created_at)
             VALUES (?1, ?2, ?3, ?4, 'free', 'active', ?5, ?6, ?7, ?8, ?9, ?10)`
          )
            .bind(
              monitorId,
              validated.domain,
              email,
              webhookCheck.url,
              latestScan.id,
              latestScan.fingerprint,
              latestScan.score,
              latestScan.grade,
              nowIso,
              nowIso
            )
            .run();

          await env.DB.prepare(
            `INSERT INTO monitor_events (id, monitor_id, domain, event_type, previous_fingerprint, new_fingerprint, summary, created_at)
             VALUES (?1, ?2, ?3, 'baseline', NULL, ?4, ?5, ?6)`
          )
            .bind(
              generateId("evt"),
              monitorId,
              validated.domain,
              latestScan.fingerprint,
              `Baseline locked (${latestScan.grade} · ${latestScan.score}/100). Scheduled 6-hourly drift checks enabled.`,
              nowIso
            )
            .run();
        }

        logInfo("monitor_registered", { monitorId, domain: validated.domain, hasWebhook: Boolean(webhookCheck.url) });

        return jsonResponse({
          ok: true,
          monitorId,
          domain: validated.domain,
          baselineFingerprint: latestScan.fingerprint,
          message: `6-hourly drift & security.txt expiry watchdog active for ${validated.domain}.`
        });
      }

      // POST /api/wtp — Day-1 Willingness-to-Pay / Founding Member Checkout Intent Capture
      if (pathname === "/api/wtp" && request.method === "POST") {
        const { text: rawBody } = await readBoundedText(request, 8192);
        let payload = {};
        try {
          payload = JSON.parse(rawBody || "{}");
        } catch {
          return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
        }

        const plan = payload.plan === "agency_29" ? "agency_29" : "pro_9";
        const email = payload.email ? String(payload.email).trim().toLowerCase().slice(0, 180) : null;
        if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
          return jsonResponse({ ok: false, error: "Please enter a valid email address." }, 400);
        }
        const domain = payload.domain ? String(payload.domain).trim().toLowerCase().slice(0, 120) : null;
        const domainsNeeded = Number.isFinite(Number(payload.domainsNeeded))
          ? Math.min(1000, Math.max(1, Math.round(Number(payload.domainsNeeded))))
          : plan === "agency_29"
            ? 25
            : 5;
        const preferredChannel = String(payload.preferredChannel || "email").slice(0, 40);
        const referrerPage = String(payload.referrerPage || "/").slice(0, 120);

        const intentId = generateId("wtp");
        if (env?.DB) {
          await env.DB.prepare(
            `INSERT INTO wtp_intents (id, plan, email, domain, domains_needed, preferred_channel, referrer_page, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`
          )
            .bind(intentId, plan, email, domain, domainsNeeded, preferredChannel, referrerPage, new Date().toISOString())
            .run();
        }

        logInfo("wtp_intent_recorded", { intentId, plan, hasEmail: Boolean(email), domainsNeeded, preferredChannel });

        return jsonResponse({
          ok: true,
          intentId,
          message: email
            ? "Spot reserved! You've locked the Founding Member 50% discount — we'll notify you as soon as self-serve Stripe checkout goes live."
            : "Upgrade interest recorded."
        });
      }

      // Fallback to static assets on Pages
      if (env?.ASSETS) {
        return env.ASSETS.fetch(request);
      }

      return jsonResponse({ ok: true, service: "wellknownguard-worker", status: "healthy" });
    } catch (err) {
      logError("unhandled_fetch_error", err, { path: pathname, method: request.method });
      return jsonResponse({ ok: false, error: "Internal edge error while processing request." }, 500);
    }
  },

  // Scheduled 6-hourly Cron Watchdog (wellknownguard-cron)
  async scheduled(controller, env, ctx) {
    const work = (async () => {
      if (!env?.DB) {
        logError("cron_missing_db", new Error("DB binding missing"));
        return;
      }

      const { results: dueMonitors } = await env.DB.prepare(
        `SELECT id, domain, webhook_url, last_fingerprint, last_score, drift_count
         FROM monitors
         WHERE status = 'active'
         ORDER BY last_checked_at ASC NULLS FIRST
         LIMIT 15`
      ).all();

      const list = dueMonitors || [];
      logInfo("cron_sweep_started", { scheduledTime: controller?.scheduledTime, count: list.length });

      for (const mon of list) {
        try {
          const result = await scanDomain(mon.domain);
          const scanId = await persistScan(env.DB, result, "cron");
          const nowIso = new Date().toISOString();

          const drifted = Boolean(mon.last_fingerprint && mon.last_fingerprint !== result.fingerprint);
          const secCheck = result.checks.find((c) => c.id === "security_txt");
          const expiringSoon =
            secCheck && typeof secCheck.daysUntilExpiry === "number" && secCheck.daysUntilExpiry <= 30;

          await env.DB.prepare(
            `UPDATE monitors
             SET last_scan_id = ?1, last_fingerprint = ?2, last_score = ?3, last_grade = ?4, last_checked_at = ?5,
                 drift_count = drift_count + ?6
             WHERE id = ?7`
          )
            .bind(
              scanId,
              result.fingerprint,
              result.score,
              result.grade,
              nowIso,
              drifted ? 1 : 0,
              mon.id
            )
            .run();

          if (drifted || expiringSoon) {
            const eventType =
              result.criticalCount > 0 ? "regression_critical" : drifted ? "drift_detected" : "expiry_warning";
            const summary = drifted
              ? `Silent config drift detected on ${mon.domain}: grade ${result.grade} (${result.score}/100, ${result.criticalCount} critical).`
              : `RFC 9116 security.txt on ${mon.domain} expires in ${secCheck.daysUntilExpiry} day(s).`;

            await env.DB.prepare(
              `INSERT INTO monitor_events (id, monitor_id, domain, event_type, previous_fingerprint, new_fingerprint, summary, details_json, created_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)`
            )
              .bind(
                generateId("evt"),
                mon.id,
                mon.domain,
                eventType,
                mon.last_fingerprint,
                result.fingerprint,
                summary,
                JSON.stringify({ scanId, score: result.score, grade: result.grade }),
                nowIso
              )
              .run();

            // Deliver optional webhook alert (Slack/Discord/JSON compatible)
            if (mon.webhook_url) {
              const checkWebhook = validateWebhookUrl(mon.webhook_url);
              if (checkWebhook.ok && checkWebhook.url) {
                const controllerAbort = new AbortController();
                const t = setTimeout(() => controllerAbort.abort(), 4500);
                try {
                  await fetch(checkWebhook.url, {
                    method: "POST",
                    signal: controllerAbort.signal,
                    headers: { "Content-Type": "application/json", "User-Agent": USER_AGENT },
                    body: JSON.stringify({
                      text: `⚠️ *WellKnownGuard Alert* — ${summary}\nReport: https://wellknownguard.pages.dev/r/${scanId}`,
                      content: `⚠️ **WellKnownGuard Alert** — ${summary}\nhttps://wellknownguard.pages.dev/r/${scanId}`,
                      event: eventType,
                      domain: mon.domain,
                      score: result.score,
                      grade: result.grade,
                      reportUrl: `https://wellknownguard.pages.dev/r/${scanId}`
                    })
                  });
                } catch (whErr) {
                  logError("cron_webhook_failed", whErr, { monitorId: mon.id, domain: mon.domain });
                } finally {
                  clearTimeout(t);
                }
              }
            }
          }
        } catch (err) {
          logError("cron_monitor_check_failed", err, { monitorId: mon.id, domain: mon.domain });
        }
      }
    })();

    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(work);
    }
    await work;
  }
};
