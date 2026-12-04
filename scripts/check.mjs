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

import fs from "node:fs/promises";
import path from "node:path";
import tls from "node:tls";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const COMPANIES_FILE = path.join(ROOT, "data", "companies.json");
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

function describeKey(oid, cert) {
  if (oid === "1.2.840.10045.2.1" && cert?.asn1Curve) return `EC (${cert.asn1Curve})`;
  if (oid === "1.2.840.10045.2.1" && cert?.nistCurve) return `EC (${cert.nistCurve})`;
  return KEY_OIDS[oid] ?? (isPostQuantumOid(oid) ? `PQ key OID ${oid}` : `OID ${oid}`);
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
          chain.push({
            subject: current.subject?.CN ?? "",
            issuer: current.issuer?.CN ?? "",
            signature: describeSignature(sigOid),
            signatureOid: sigOid,
            key: describeKey(keyOid, current),
            keyOid,
            pq: isPostQuantumOid(sigOid),
            validTo: current.valid_to ?? ""
          });

          current = current.issuerCertificate;
          depth += 1;
        }

        const ephemeral = socket.getEphemeralKeyInfo();
        const group = ephemeral?.name ?? "unknown";
        const pqKem = /MLKEM|ML-KEM/i.test(group);
        const leaf = chain[0] ?? null;

        resolve({
          host,
          ok: true,
          tlsVersion: socket.getProtocol(),
          cipher: socket.getCipher()?.name ?? "",
          group,
          pqKem,
          cert: leaf
            ? {
                subject: leaf.subject,
                issuer: leaf.issuer,
                signature: leaf.signature,
                signatureOid: leaf.signatureOid,
                key: leaf.key,
                keyOid: leaf.keyOid,
                pq: leaf.pq,
                validTo: leaf.validTo,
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

async function probeHost(host) {
  let lastError;
  for (let attempt = 1; attempt <= ATTEMPTS; attempt += 1) {
    try {
      return await probeOnce(host, true);
    } catch (error) {
      lastError = error;
      // Some old endpoints may not do TLS 1.3. Retry once with the default
      // range on the final attempt so we can distinguish "no PQ KEM" from
      // "handshake failed".
      if (attempt === ATTEMPTS) {
        try {
          return await probeOnce(host, false);
        } catch (fallbackError) {
          lastError = fallbackError;
        }
      } else {
        await sleep(500 * attempt);
      }
    }
  }
  return { host, ok: false, error: lastError?.message ?? "unknown error" };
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
  const companies = meta.companies;

  const jobs = [];
  for (const company of companies) {
    for (const host of company.hosts) {
      jobs.push({ company, host });
    }
  }

  console.error(`Probing ${jobs.length} hostnames for ${companies.length} companies...`);
  const probes = await mapLimit(jobs, CONCURRENCY, async ({ company, host }) => {
    const result = await probeHost(host);
    const status = result.ok
      ? `${result.group} / ${result.cert?.signature ?? "no cert"}`
      : `ERROR ${result.error}`;
    console.error(`  ${company.name.padEnd(12)} ${host.padEnd(28)} ${status}`);
    return { companyId: company.id, result };
  });

  const byCompany = new Map();
  for (const company of companies) {
    byCompany.set(company.id, []);
  }
  for (const probe of probes) {
    byCompany.get(probe.companyId).push(probe.result);
  }

  const liveCompanies = companies.map((company) => {
    const results = byCompany.get(company.id) ?? [];
    const primary = results.find((result) => result.host === company.primaryHost) ?? results[0] ?? null;
    return {
      id: company.id,
      name: company.name,
      core: company.core,
      primaryHost: company.primaryHost,
      results,
      primary,
      pqKemAny: results.some((result) => result.ok && result.pqKem),
      pqCertAny: results.some((result) => result.ok && result.cert?.pq)
    };
  });

  const core = liveCompanies.filter((company) => company.core);
  const allResults = liveCompanies.flatMap((company) => company.results);
  const summary = {
    signatories: core.length,
    pqKemPrimary: core.filter((company) => company.primary?.ok && company.primary.pqKem).length,
    pqCertPrimary: core.filter((company) => company.primary?.ok && company.primary.cert?.pq).length,
    pqKemAny: core.filter((company) => company.pqKemAny).length,
    pqCertAny: core.filter((company) => company.pqCertAny).length,
    hostsChecked: allResults.length,
    hostsOk: allResults.filter((result) => result.ok).length,
    hostsFailed: allResults.filter((result) => !result.ok).length
  };

  const generatedAt = new Date().toISOString();
  const live = {
    generatedAt,
    date: generatedAt.slice(0, 10),
    runId: process.env.GITHUB_RUN_ID ?? null,
    summary,
    companies: liveCompanies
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
    hostsChecked: summary.hostsChecked
  };
  const withoutToday = history.filter((entry) => entry.date !== snapshot.date);
  const nextHistory = [...withoutToday, snapshot]
    .sort((a, b) => a.date.localeCompare(b.date))
    .slice(-180);

  await fs.writeFile(HISTORY_FILE, `${JSON.stringify(nextHistory, null, 2)}\n`, "utf8");

  console.error(
    `\nSummary: PQ key exchange ${summary.pqKemPrimary}/${summary.signatories} (primary), ` +
      `PQ certificate ${summary.pqCertPrimary}/${summary.signatories} (primary). ` +
      `${summary.hostsOk}/${summary.hostsChecked} probes succeeded.`
  );

  if (summary.hostsOk === 0) {
    console.error("No probes succeeded — refusing to publish an empty snapshot.");
    process.exitCode = 1;
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
