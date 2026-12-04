#!/usr/bin/env node
/**
 * Live TLS probe for the Post-Quantum HTTPS Reality Check dashboard.
 *
 * For each signatory we open a TLS 1.3 connection to a small set of
 * first-party hostnames and record:
 *   1. the negotiated key-exchange group (is it X25519MLKEM768?)
 *   2. the signature algorithm on every certificate in the served chain
 *
 * A post-quantum key exchange is NOT a post-quantum certificate. This script
 * keeps those two facts separate on purpose.
 *
 * Requires Node.js 24+ (OpenSSL 3.5), which knows X25519MLKEM768 and can
 * expose the negotiated TLS group.
 */

import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import tls from "node:tls";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const COMPANIES_FILE = path.join(ROOT, "data", "companies.json");
const ADVOCATES_FILE = path.join(ROOT, "data", "advocates.json");
const LIVE_FILE = path.join(ROOT, "site", "data", "live.json");
const HISTORY_FILE = path.join(ROOT, "site", "data", "history.json");

const TIMEOUT_MS = 12_000;
const ATTEMPTS = 3;
const CONCURRENCY = 6;

/* ------------------------------------------------------------------ */
/* Minimal DER reader — enough to read OIDs out of an X.509 cert.      */
/* ------------------------------------------------------------------ */

function readTLV(buf, offset) {
  if (offset + 2 > buf.length) throw new Error("DER: truncated header");
  const tag = buf[offset];
  let length = buf[offset + 1];
  let header = 2;

  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4 || offset + 2 + count > buf.length) {
      throw new Error("DER: unsupported length");
    }
    length = 0;
    for (let i = 0; i < count; i += 1) {
      length = length * 256 + buf[offset + 2 + i];
    }
    header = 2 + count;
  }

  const contentStart = offset + header;
  const end = contentStart + length;
  if (end > buf.length) throw new Error("DER: truncated value");
  return { tag, length, header, offset, contentStart, end };
}

function readChildren(buf, node) {
  const out = [];
  let offset = node.contentStart;
  while (offset < node.end) {
    const child = readTLV(buf, offset);
    out.push(child);
    offset = child.end;
  }
  return out;
}

function readOid(buf, node) {
  const bytes = buf.subarray(node.contentStart, node.end);
  if (bytes.length === 0) throw new Error("DER: empty OID");

  const first = bytes[0];
  const parts = [Math.floor(first / 40), first % 40];
  let value = 0;
  for (let i = 1; i < bytes.length; i += 1) {
    value = value * 128 + (bytes[i] & 0x7f);
    if ((bytes[i] & 0x80) === 0) {
      parts.push(value);
      value = 0;
    }
  }
  return parts.join(".");
}

/** Outer signatureAlgorithm of a DER-encoded X.509 certificate. */
function certificateSignatureOid(der) {
  const cert = readTLV(der, 0);
  const children = readChildren(der, cert);
  if (children.length < 3) throw new Error("DER: not an X.509 certificate");
  const algorithm = children[1];
  const algorithmChildren = readChildren(der, algorithm);
  return readOid(der, algorithmChildren[0]);
}

/** SubjectPublicKeyInfo algorithm OID of a DER-encoded X.509 certificate. */
function certificateKeyOid(der) {
  const cert = readTLV(der, 0);
  const tbs = readChildren(der, cert)[0];
  const fields = readChildren(der, tbs);
  const base = fields[0].tag === 0xa0 ? 1 : 0; // optional [0] version
  const spki = fields[base + 5];
  if (!spki) throw new Error("DER: no SubjectPublicKeyInfo");
  const algorithm = readChildren(der, spki)[0];
  const algorithmChildren = readChildren(der, algorithm);
  return readOid(der, algorithmChildren[0]);
}

/* ------------------------------------------------------------------ */
/* Algorithm names                                                     */
/* ------------------------------------------------------------------ */

const SIGNATURE_OIDS = {
  "1.2.840.113549.1.1.4": "RSA-MD5",
  "1.2.840.113549.1.1.5": "RSA-SHA1",
  "1.2.840.113549.1.1.11": "RSA-SHA256",
  "1.2.840.113549.1.1.12": "RSA-SHA384",
  "1.2.840.113549.1.1.13": "RSA-SHA512",
  "1.2.840.10045.4.3.2": "ECDSA P-256",
  "1.2.840.10045.4.3.3": "ECDSA P-384",
  "1.2.840.10045.4.3.4": "ECDSA P-521",
  "1.3.101.112": "Ed25519",
  "1.3.101.113": "Ed448",
  "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
  "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
  "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
  // SLH-DSA (FIPS 205): SHA-2 and SHAKE parameter sets.
  "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
  "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
  "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
  "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
  "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
  "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
  "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
  "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
  "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
  "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
  "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
  "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f"
};

const KEY_OIDS = {
  "1.2.840.113549.1.1.1": "RSA",
  "1.2.840.10045.2.1": "EC",
  "1.3.101.112": "Ed25519",
  "1.3.101.113": "Ed448",
  "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
  "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
  "2.16.840.1.101.3.4.3.19": "ML-DSA-87"
};

function isPostQuantumOid(oid) {
  return (
    oid.startsWith("2.16.840.1.101.3.4.3.") || // ML-DSA + SLH-DSA
    oid.startsWith("1.3.6.1.4.1.44363.47.") // Merkle Tree Certificate
  );
}

function describeSignature(oid) {
  return SIGNATURE_OIDS[oid] ?? (isPostQuantumOid(oid) ? `PQ OID ${oid}` : `OID ${oid}`);
}

function normalizeCurve(name) {
  if (!name) return null;
  const value = String(name).toLowerCase();
  if (value === "prime256v1" || value === "secp256r1" || value === "p-256") return "P-256";
  if (value === "secp384r1" || value === "p-384") return "P-384";
  if (value === "secp521r1" || value === "p-521") return "P-521";
  if (value === "x25519") return "X25519";
  if (value === "x448") return "X448";
  return name;
}

function describeKey(oid, cert, curve, bits) {
  const namedCurve = curve ?? normalizeCurve(cert?.asn1Curve ?? cert?.nistCurve);
  if (oid === "1.2.840.10045.2.1") return namedCurve ? `EC ${namedCurve}` : "EC";
  if (oid === "1.2.840.113549.1.1.1") return bits ? `RSA ${bits}` : "RSA";
  return KEY_OIDS[oid] ?? (isPostQuantumOid(oid) ? `PQ key OID ${oid}` : `OID ${oid}`);
}

/**
 * Classify the negotiated key-exchange group against the browser guidance:
 *   pq    — hybrid post-quantum (X25519MLKEM768)
 *   p384  — Mozilla's preferred classical fallback when hybrid is unavailable
 *   x25519 / p256 — weaker classical fallbacks Mozilla now ranks below P-384
 */
function classifyKex(group) {
  if (!group || group === "unknown") return "none";
  if (/MLKEM|ML-KEM/i.test(group)) return "pq";
  if (/secp384r1|P-384/i.test(group)) return "p384";
  if (/X25519/i.test(group)) return "x25519";
  if (/prime256v1|secp256r1|P-256/i.test(group)) return "p256";
  return "other";
}

/* ------------------------------------------------------------------ */
/* TLS probe                                                           */
/* ------------------------------------------------------------------ */

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function probeOnce(host, forceTls13) {
  return new Promise((resolve, reject) => {
    const options = {
      host,
      port: 443,
      servername: host,
      ALPNProtocols: ["http/1.1"],
      rejectUnauthorized: false, // we inspect the bytes; we do not grade trust
      checkServerIdentity: () => undefined,
      timeout: TIMEOUT_MS
    };
    if (forceTls13) {
      options.minVersion = "TLSv1.3";
      options.maxVersion = "TLSv1.3";
    }

    const socket = tls.connect(options, () => {
      try {
        const peer = socket.getPeerCertificate(true);
        const chain = [];
        const seen = new Set();
        let current = peer;
        let depth = 0;

        while (current && current.raw && depth < 10) {
          const fingerprint = current.fingerprint256 ?? `${depth}`;
          if (seen.has(fingerprint)) break;
          seen.add(fingerprint);

          const raw = current.raw;
          const sigOid = certificateSignatureOid(raw);
          const keyOid = certificateKeyOid(raw);
          const sha256 = crypto.createHash("sha256").update(raw).digest("hex");
          const keyCurve = normalizeCurve(current.asn1Curve ?? current.nistCurve);
          const keyBits = Number.isFinite(current.bits) ? current.bits : null;
          const fingerprint256 =
            current.fingerprint256 ??
            sha256
              .toUpperCase()
              .match(/../g)
              .join(":");
          chain.push({
            subject: current.subject?.CN ?? "",
            issuer: current.issuer?.CN ?? "",
            signature: describeSignature(sigOid),
            signatureOid: sigOid,
            key: describeKey(keyOid, current, keyCurve, keyBits),
            keyOid,
            keyCurve,
            keyBits,
            isP256: keyCurve === "P-256",
            isCa: depth > 0,
            pq: isPostQuantumOid(sigOid),
            sha256,
            fingerprint256,
            validFrom: current.valid_from ?? "",
            validTo: current.valid_to ?? "",
            ...(depth === 0 ? { derBase64: raw.toString("base64") } : {})
          });

          current = current.issuerCertificate;
          depth += 1;
        }

        const ephemeral = socket.getEphemeralKeyInfo();
        const group = ephemeral?.name ?? "unknown";
        const pqKem = /MLKEM|ML-KEM/i.test(group);
        const kexClass = classifyKex(group);
        const leaf = chain[0] ?? null;
        const p256Ca = chain.filter((link) => link.isCa && link.isP256);
        const p256Any = chain.filter((link) => link.isP256);

        resolve({
          host,
          ok: true,
          tlsVersion: socket.getProtocol(),
          cipher: socket.getCipher()?.name ?? "",
          group,
          pqKem,
          kexClass,
          cert: leaf
            ? {
                subject: leaf.subject,
                issuer: leaf.issuer,
                signature: leaf.signature,
                signatureOid: leaf.signatureOid,
                key: leaf.key,
                keyOid: leaf.keyOid,
                keyCurve: leaf.keyCurve,
                keyBits: leaf.keyBits,
                pq: leaf.pq,
                sha256: leaf.sha256,
                fingerprint256: leaf.fingerprint256,
                validFrom: leaf.validFrom,
                validTo: leaf.validTo,
                derBase64: leaf.derBase64,
                // Chrome (15 Mar 2027): distrust a chain that contains a
                // CA key using ECDSA P-256. The leaf key is not a CA key.
                p256Ca: p256Ca.length > 0,
                p256CaNames: [...new Set(p256Ca.map((link) => link.subject).filter(Boolean))],
                p256Any: p256Any.length > 0,
                chrome2027: p256Ca.length === 0,
                chainKeys: chain.map((link) => link.key),
                chain
              }
            : null
        });

        socket.end();
      } catch (error) {
        socket.destroy();
        reject(error);
      }
    });

    socket.on("error", reject);
    socket.on("timeout", () => {
      socket.destroy();
      reject(new Error("TLS handshake timed out"));
    });
  });
}

/**
 * Mozilla recommends P-384 key exchange where hybrid PQ cannot be deployed,
 * including on TLS 1.2-only servers. Force a TLS 1.2 handshake that offers
 * only secp384r1 so the result is unambiguous.
 */
function probeTls12P384(host) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host,
        port: 443,
        servername: host,
        ALPNProtocols: ["http/1.1"],
        rejectUnauthorized: false,
        checkServerIdentity: () => undefined,
        minVersion: "TLSv1.2",
        maxVersion: "TLSv1.2",
        ecdhCurve: "secp384r1",
        timeout: TIMEOUT_MS
      },
      () => {
        try {
          const info = socket.getEphemeralKeyInfo();
          resolve({
            ok: true,
            protocol: socket.getProtocol(),
            group: info?.name ?? "unknown",
            size: info?.size ?? null,
            cipher: socket.getCipher()?.name ?? ""
          });
        } catch (error) {
          resolve({ ok: false, error: error.message });
        }
        socket.end();
      }
    );
    socket.on("error", (error) => resolve({ ok: false, error: error.message }));
    socket.on("timeout", () => {
      socket.destroy();
      resolve({ ok: false, error: "TLS 1.2 P-384 handshake timed out" });
    });
  });
}

async function probeHost(host) {
  let lastError;
  let result = null;
  for (let attempt = 1; attempt <= ATTEMPTS; attempt += 1) {
    try {
      result = await probeOnce(host, true);
      break;
    } catch (error) {
      lastError = error;
      // Some old endpoints may not do TLS 1.3. Retry once with the default
      // range on the final attempt so we can distinguish "no PQ KEM" from
      // "handshake failed".
      if (attempt === ATTEMPTS) {
        try {
          result = await probeOnce(host, false);
        } catch (fallbackError) {
          lastError = fallbackError;
        }
      } else {
        await sleep(500 * attempt);
      }
    }
  }
  if (!result) {
    return { host, ok: false, error: lastError?.message ?? "unknown error" };
  }
  if (!result.pqKem) {
    result.tls12P384 = await probeTls12P384(host);
  }
  return result;
}

async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let cursor = 0;

  async function worker() {
    while (cursor < items.length) {
      const index = cursor;
      cursor += 1;
      results[index] = await fn(items[index], index);
    }
  }

  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

/* ------------------------------------------------------------------ */
/* Main                                                               */
/* ------------------------------------------------------------------ */

async function readJson(file, fallback) {
  try {
    return JSON.parse(await fs.readFile(file, "utf8"));
  } catch {
    return fallback;
  }
}

/**
 * Save one PEM file per unique leaf certificate and maintain a public
 * evidence index. Duplicate certificates seen on several hostnames share
 * the same file; firstSeen is preserved across runs.
 */
async function saveCertificateEvidence(groups, generatedAt) {
  const dir = path.join(ROOT, "site", "data", "certs");
  const indexFile = path.join(dir, "index.json");
  await fs.mkdir(dir, { recursive: true });

  const existing = await readJson(indexFile, { certificates: [] });
  const entries = new Map((existing.certificates ?? []).map((entry) => [entry.sha256, entry]));
  const observed = new Map();

  for (const group of groups) {
    for (const result of group.results ?? []) {
      const cert = result.ok ? result.cert : null;
      if (!cert?.sha256 || !cert.derBase64) continue;
      const record = observed.get(cert.sha256) ?? { cert, hosts: [] };
      record.hosts.push(result.host);
      observed.set(cert.sha256, record);
    }
  }

  for (const [sha256, { cert, hosts }] of observed) {
    const fileName = `sha256-${sha256}.pem`;
    const publicPath = `data/certs/${fileName}`;
    const pemFile = path.join(dir, fileName);

    try {
      await fs.access(pemFile);
    } catch {
      const body = cert.derBase64.match(/.{1,64}/g).join("\n");
      await fs.writeFile(
        pemFile,
        `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----\n`,
        "utf8"
      );
    }

    const previous = entries.get(sha256);
    entries.set(sha256, {
      sha256,
      fingerprint256: cert.fingerprint256,
      file: publicPath,
      subject: cert.subject,
      issuer: cert.issuer,
      signature: cert.signature,
      key: cert.key,
      validFrom: cert.validFrom,
      validTo: cert.validTo,
      firstSeen: previous?.firstSeen ?? generatedAt,
      lastSeen: generatedAt,
      hosts: [...new Set([...(previous?.hosts ?? []), ...hosts])].sort()
    });
    cert.evidence = publicPath;
  }

  const certificates = [...entries.values()].sort(
    (a, b) => new Date(a.validTo).getTime() - new Date(b.validTo).getTime()
  );
  await fs.writeFile(
    indexFile,
    `${JSON.stringify({ generatedAt, certificates }, null, 2)}\n`,
    "utf8"
  );

  // Keep the live JSON small: the DER bytes are now in the evidence files.
  for (const group of groups) {
    for (const result of group.results ?? []) {
      if (!result.cert) continue;
      delete result.cert.derBase64;
      for (const link of result.cert.chain ?? []) {
        delete link.derBase64;
      }
    }
  }

  return certificates.length;
}

async function main() {
  const nodeMajor = Number(process.versions.node.split(".")[0]);
  if (nodeMajor < 24) {
    console.error(
      `Node.js 24+ is required (found ${process.version}, OpenSSL ${process.versions.openssl}).\n` +
        "Older Node.js versions cannot negotiate X25519MLKEM768 and would report a false 0/8."
    );
    process.exitCode = 1;
    return;
  }

  const meta = JSON.parse(await fs.readFile(COMPANIES_FILE, "utf8"));
  const advocateMeta = await readJson(ADVOCATES_FILE, { organisations: [] });
  const companies = meta.companies;
  const advocates = advocateMeta.organisations ?? [];

  const jobs = [];
  for (const company of companies) {
    for (const host of company.hosts) {
      jobs.push({ kind: "signatory", entity: company, host });
    }
  }
  for (const organisation of advocates) {
    for (const host of organisation.hosts) {
      jobs.push({ kind: "advocate", entity: organisation, host });
    }
  }

  console.error(
    `Probing ${jobs.length} hostnames for ${companies.length} companies and ${advocates.length} promoters...`
  );
  const probes = await mapLimit(jobs, CONCURRENCY, async ({ kind, entity, host }) => {
    const result = await probeHost(host);
    const status = result.ok
      ? `${result.group} / ${result.cert?.signature ?? "no cert"}`
      : `ERROR ${result.error}`;
    console.error(`  ${entity.name.padEnd(12)} ${host.padEnd(28)} ${status}`);
    return { kind, entityId: entity.id, result };
  });

  const byEntity = new Map();
  const entityKey = (kind, id) => `${kind}:${id}`;
  for (const company of companies) {
    byEntity.set(entityKey("signatory", company.id), []);
  }
  for (const organisation of advocates) {
    byEntity.set(entityKey("advocate", organisation.id), []);
  }
  for (const probe of probes) {
    byEntity.get(entityKey(probe.kind, probe.entityId)).push(probe.result);
  }

  const liveFor = (entity, kind) => {
    const results = byEntity.get(entityKey(kind, entity.id)) ?? [];
    const primary = results.find((result) => result.host === entity.primaryHost) ?? results[0] ?? null;
    return {
      id: entity.id,
      name: entity.name,
      core: entity.core ?? false,
      primaryHost: entity.primaryHost,
      results,
      primary,
      pqKemAny: results.some((result) => result.ok && result.pqKem),
      pqCertAny: results.some((result) => result.ok && result.cert?.pq),
      chrome2027Any: results.some((result) => result.ok && result.cert?.chrome2027),
      p256CaAny: results.some((result) => result.ok && result.cert?.p256Ca)
    };
  };

  const liveCompanies = companies.map((company) => liveFor(company, "signatory"));
  const liveAdvocates = advocates.map((organisation) => ({
    ...liveFor(organisation, "advocate"),
    category: organisation.category,
    role: organisation.role,
    detail: organisation.detail,
    sources: organisation.sources ?? []
  }));

  const core = liveCompanies.filter((company) => company.core);
  const allResults = liveCompanies.flatMap((company) => company.results);
  const advocateResults = liveAdvocates.flatMap((organisation) => organisation.results);
  const summary = {
    signatories: core.length,
    pqKemPrimary: core.filter((company) => company.primary?.ok && company.primary.pqKem).length,
    pqCertPrimary: core.filter((company) => company.primary?.ok && company.primary.cert?.pq).length,
    pqKemAny: core.filter((company) => company.pqKemAny).length,
    pqCertAny: core.filter((company) => company.pqCertAny).length,
    hostsChecked: allResults.length,
    hostsOk: allResults.filter((result) => result.ok).length,
    hostsFailed: allResults.filter((result) => !result.ok).length,
    // Chrome, 15 March 2027: a chain with an ECDSA P-256 CA key will be
    // distrusted. "Primary" is the headline host; "any" covers every probe.
    chrome2027Primary: core.filter(
      (company) => company.primary?.ok && company.primary.cert?.chrome2027
    ).length,
    chrome2027Any: core.filter((company) => company.chrome2027Any).length,
    p256CaPrimary: core.filter(
      (company) => company.primary?.ok && company.primary.cert?.p256Ca
    ).length,
    // Chrome also *encourages* moving the server's own leaf key off P-256.
    // This is advisory, not the 2027 trust cutoff.
    leafP256Primary: core.filter(
      (company) => company.primary?.ok && company.primary.cert?.keyCurve === "P-256"
    ).length,
    // Mozilla: P-384 fallback on hosts that did not get hybrid PQ.
    nonPqHosts: [...allResults, ...advocateResults].filter(
      (result) => result.ok && !result.pqKem
    ).length,
    nonPqP384Ok: [...allResults, ...advocateResults].filter(
      (result) => result.ok && !result.pqKem && result.tls12P384?.ok
    ).length,
    // Mozilla guidance: where hybrid PQ is unavailable, prefer P-384.
    classicalPrimary: core.filter(
      (company) => company.primary?.ok && !company.primary.pqKem
    ).length,
    classicalP384: allResults.filter((result) => result.ok && result.kexClass === "p384").length,
    classicalX25519: allResults.filter((result) => result.ok && result.kexClass === "x25519").length,
    classicalP256: allResults.filter((result) => result.ok && result.kexClass === "p256").length,
    advocates: liveAdvocates.length,
    advocateKemPrimary: liveAdvocates.filter(
      (organisation) => organisation.primary?.ok && organisation.primary.pqKem
    ).length,
    advocateCertPrimary: liveAdvocates.filter(
      (organisation) => organisation.primary?.ok && organisation.primary.cert?.pq
    ).length,
    advocateKemAny: liveAdvocates.filter((organisation) => organisation.pqKemAny).length,
    advocateCertAny: liveAdvocates.filter((organisation) => organisation.pqCertAny).length,
    advocateHostsChecked: advocateResults.length,
    advocateHostsOk: advocateResults.filter((result) => result.ok).length,
    advocateHostsFailed: advocateResults.filter((result) => !result.ok).length,
    advocateChrome2027Primary: liveAdvocates.filter(
      (organisation) => organisation.primary?.ok && organisation.primary.cert?.chrome2027
    ).length,
    advocateP256CaPrimary: liveAdvocates.filter(
      (organisation) => organisation.primary?.ok && organisation.primary.cert?.p256Ca
    ).length,
    advocateLeafP256Primary: liveAdvocates.filter(
      (organisation) => organisation.primary?.ok && organisation.primary.cert?.keyCurve === "P-256"
    ).length
  };

  const generatedAt = new Date().toISOString();
  const evidenceCount = await saveCertificateEvidence(
    [...liveCompanies, ...liveAdvocates],
    generatedAt
  );
  const live = {
    generatedAt,
    date: generatedAt.slice(0, 10),
    runId: process.env.GITHUB_RUN_ID ?? null,
    summary,
    companies: liveCompanies,
    advocates: liveAdvocates
  };

  await fs.mkdir(path.dirname(LIVE_FILE), { recursive: true });
  await fs.writeFile(LIVE_FILE, `${JSON.stringify(live, null, 2)}\n`, "utf8");

  // Append one snapshot per UTC day, keep the most recent 180 days.
  const history = await readJson(HISTORY_FILE, []);
  const snapshot = {
    date: live.date,
    pqKemPrimary: summary.pqKemPrimary,
    pqCertPrimary: summary.pqCertPrimary,
    pqKemAny: summary.pqKemAny,
    pqCertAny: summary.pqCertAny,
    hostsOk: summary.hostsOk,
    hostsChecked: summary.hostsChecked,
    chrome2027Primary: summary.chrome2027Primary,
    p256CaPrimary: summary.p256CaPrimary,
    advocates: summary.advocates,
    advKemPrimary: summary.advocateKemPrimary,
    advCertPrimary: summary.advocateCertPrimary,
    advChrome2027Primary: summary.advocateChrome2027Primary
  };
  const withoutToday = history.filter((entry) => entry.date !== snapshot.date);
  const nextHistory = [...withoutToday, snapshot]
    .sort((a, b) => a.date.localeCompare(b.date))
    .slice(-180);

  await fs.writeFile(HISTORY_FILE, `${JSON.stringify(nextHistory, null, 2)}\n`, "utf8");

  console.error(
    `\nSignatories: PQ key exchange ${summary.pqKemPrimary}/${summary.signatories} (primary), ` +
      `PQ certificate ${summary.pqCertPrimary}/${summary.signatories} (primary). ` +
      `${summary.hostsOk}/${summary.hostsChecked} probes succeeded.`
  );
  console.error(
    `Promoters:   PQ key exchange ${summary.advocateKemPrimary}/${summary.advocates} (primary), ` +
      `PQ certificate ${summary.advocateCertPrimary}/${summary.advocates} (primary). ` +
      `${summary.advocateHostsOk}/${summary.advocateHostsChecked} probes succeeded.`
  );
  console.error(
    `Chrome 2027: ${summary.chrome2027Primary}/${summary.signatories} signatories and ` +
      `${summary.advocateChrome2027Primary}/${summary.advocates} promoters have no P-256 CA key in the served chain.`
  );
  console.error(
    `P-384:       ${summary.nonPqP384Ok}/${summary.nonPqHosts} non-PQ hosts accept a TLS 1.2 P-384 handshake.`
  );
  console.error(`Evidence:    ${evidenceCount} unique leaf certificate(s) in site/data/certs.`);

  if (summary.hostsOk === 0) {
    console.error("No probes succeeded — refusing to publish an empty snapshot.");
    process.exitCode = 1;
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
