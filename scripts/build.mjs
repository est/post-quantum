#!/usr/bin/env node
/**
 * Render the static dashboard from data/companies.json + site/data/live.json.
 * No runtime dependencies, no client-side framework.
 */

import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const COMPANIES_FILE = path.join(ROOT, "data", "companies.json");
const ADVOCATES_FILE = path.join(ROOT, "data", "advocates.json");
const LIVE_FILE = path.join(ROOT, "site", "data", "live.json");
const HISTORY_FILE = path.join(ROOT, "site", "data", "history.json");
const OUTPUT_FILE = path.join(ROOT, "site", "index.html");

const esc = (value) =>
  String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");

const badge = (text, tone = "neutral") =>
  `<span class="badge badge--${tone}">${esc(text)}</span>`;

const yes = (ok, label) =>
  ok
    ? `<span class="mark mark--yes" aria-label="${esc(label ?? "yes")}">✓</span>`
    : `<span class="mark mark--no" aria-label="${esc(label ?? "no")}">✗</span>`;

function formatUtc(iso) {
  const date = new Date(iso);
  const formatted = new Intl.DateTimeFormat("en-GB", {
    day: "numeric",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    timeZone: "UTC",
    hour12: false
  }).format(date);
  return `${formatted} UTC`;
}

function formatDate(iso) {
  const date = new Date(`${iso}T00:00:00Z`);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat("en-GB", {
    day: "numeric",
    month: "short",
    year: "numeric",
    timeZone: "UTC"
  }).format(date);
}

function formatCertDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat("en-GB", {
    day: "numeric",
    month: "short",
    year: "numeric",
    timeZone: "UTC"
  }).format(date);
}

function fingerprintLink(cert) {
  if (!cert?.sha256) return "";
  const href = cert.evidence ?? `data/certs/sha256-${cert.sha256}.pem`;
  return `<a class="fingerprint mono" href="${esc(href)}" target="_blank" rel="noopener noreferrer" title="SHA-256: ${esc(cert.fingerprint256 ?? cert.sha256)}">SHA-256 ${esc(cert.sha256.slice(0, 16))}…</a>`;
}

function validityCell(cert, ok) {
  if (!ok || !cert) return "—";
  return `<span class="small">Renewed ${esc(formatCertDate(cert.validFrom))}</span><span class="cell-note">Next renewal ${esc(formatCertDate(cert.validTo))}</span>`;
}

function chrome2027Cell(cert, ok) {
  if (!ok || !cert) return "—";
  if (cert.chrome2027) {
    return `<span class="badge badge--good">Clear</span><span class="cell-note">No P-256 CA key in served chain</span>`;
  }
  const names = cert.p256CaNames?.length ? cert.p256CaNames.join(", ") : "P-256 CA key";
  return `<span class="badge badge--bad">P-256 CA</span><span class="cell-note">Reissue before 15&nbsp;Mar&nbsp;2027: ${esc(names)}</span>`;
}

function kexCell(result) {
  if (!result?.ok) return badge("failed", "muted");
  const group = result.group ?? "unknown";
  if (result.pqKem) {
    return `${badge(group, "good")}<span class="cell-note">Hybrid PQ</span>`;
  }
  const p384 = result.tls12P384
    ? `<span class="cell-note">TLS 1.2 P-384: ${result.tls12P384.ok ? "yes" : "no"}</span>`
    : "";
  if (result.kexClass === "p384") {
    return `${badge(group, "warn")}<span class="cell-note">Classical; Mozilla’s preferred fallback</span>${p384}`;
  }
  if (result.kexClass === "x25519") {
    return `${badge(group, "warn")}<span class="cell-note">Classical; Mozilla ranks P-384 above it</span>${p384}`;
  }
  return `${badge(group, "classical")}<span class="cell-note">No PQ key exchange</span>${p384}`;
}

function chainKeysCell(cert, ok) {
  if (!ok || !cert?.chainKeys?.length) return "";
  return `<span class="cell-note mono">chain: ${esc(cert.chainKeys.join(" → "))}</span>`;
}

function sourceLinks(sources = []) {
  return sources
    .map(
      (source) =>
        `<a href="${esc(source.url)}" target="_blank" rel="noopener noreferrer">${esc(source.label)}</a>`
    )
    .join("");
}

function statusTone(level) {
  if (level === "ga" || level === "production") return "good";
  if (level === "pilot" || level === "committed") return "warn";
  if (level === "roadmap" || level === "limited") return "info";
  return "muted";
}

function publicTone(level) {
  if (level === "production") return "good";
  if (level === "pilot") return "warn";
  if (level === "committed") return "info";
  if (level === "roadmap") return "info";
  return "muted";
}

function renderPrimaryTable(rows) {
  return rows
    .map((row) => {
      const live = row.live?.primary;
      const ok = live?.ok;
      const cert = live?.cert;
      const certTone = cert?.pq ? "good" : ok ? "classical" : "muted";
      const certMark = ok
        ? cert?.pq
          ? yes(true, "post-quantum certificate")
          : yes(false, "classical certificate")
        : "—";

      return `
        <tr>
          <th scope="row">
            <span class="co">${esc(row.name)}</span>
            <span class="role">${esc(row.role)}</span>
          </th>
          <td data-label="Host probed">
            <a class="mono" href="https://${esc(row.primaryHost)}/" target="_blank" rel="noopener noreferrer">${esc(row.primaryHost)}</a>
          </td>
          <td data-label="Key exchange">
            ${kexCell(live)}
          </td>
          <td data-label="Certificate signature">
            ${badge(cert?.signature ?? "unknown", certTone)}
            <span class="cell-note">${certMark} ${ok ? (cert?.pq ? "PQ certificate" : "classical certificate") : "probe failed"}</span>
          </td>
          <td data-label="Validity">${validityCell(cert, ok)}</td>
          <td data-label="Chrome 2027">${chrome2027Cell(cert, ok)}</td>
          <td data-label="Issued by">
            <span class="small">${esc(cert?.issuer ?? "—")}</span>
            <span class="cell-note mono">${esc(cert?.key ?? "")}</span>
            ${chainKeysCell(cert, ok)}
            ${cert?.sha256 ? `<span class="cell-note">${fingerprintLink(cert)}</span>` : ""}
          </td>
        </tr>`;
    })
    .join("");
}

function renderPromoterTable(rows) {
  return rows
    .map((row) => {
      const live = row.live?.primary;
      const ok = live?.ok;
      const cert = live?.cert;
      const certTone = cert?.pq ? "good" : ok ? "classical" : "muted";

      return `
        <tr>
          <th scope="row">
            <span class="co">${esc(row.name)}</span>
            <span class="role">${esc(row.role)} · ${esc(row.category)}</span>
            <span class="cell-note">${esc(row.detail)}</span>
            <span class="sources">${sourceLinks(row.sources)}</span>
          </th>
          <td data-label="Host probed">
            <a class="mono" href="https://${esc(row.primaryHost)}/" target="_blank" rel="noopener noreferrer">${esc(row.primaryHost)}</a>
          </td>
          <td data-label="Key exchange">
            ${kexCell(live)}
          </td>
          <td data-label="Certificate signature">
            ${badge(cert?.signature ?? "unknown", certTone)}
            <span class="cell-note">${ok ? (cert?.pq ? yes(true, "post-quantum certificate") : yes(false, "classical certificate")) : "—"} ${ok ? (cert?.pq ? "PQ certificate" : "classical certificate") : "probe failed"}</span>
          </td>
          <td data-label="Validity">${validityCell(cert, ok)}</td>
          <td data-label="Chrome 2027">${chrome2027Cell(cert, ok)}</td>
          <td data-label="Issued by">
            <span class="small">${esc(cert?.issuer ?? "—")}</span>
            <span class="cell-note mono">${esc(cert?.key ?? "")}</span>
            ${chainKeysCell(cert, ok)}
            ${cert?.sha256 ? `<span class="cell-note">${fingerprintLink(cert)}</span>` : ""}
          </td>
        </tr>`;
    })
    .join("");
}

function renderAllProbes(rows) {
  const rowsHtml = rows
    .flatMap((row) =>
      (row.live?.results ?? []).map((result) => {
        const ok = result.ok;
        return `
          <tr>
            <td>${esc(row.name)}${row.core ? "" : ' <span class="tag">ninth</span>'}</td>
            <td class="mono">${esc(result.host)}</td>
            <td>${kexCell(result)}</td>
            <td>${ok ? badge(result.cert?.signature ?? "—", result.cert?.pq ? "good" : "classical") : "—"}</td>
            <td>${ok ? esc(formatCertDate(result.cert?.validTo)) : "—"}</td>
            <td>${ok ? (result.cert?.chrome2027 ? badge("clear", "good") : badge("P-256 CA", "bad")) : "—"}</td>
            <td>${ok ? esc(result.cert?.issuer ?? "—") : esc(result.error ?? "—")}${ok && result.cert?.sha256 ? `<br />${fingerprintLink(result.cert)}` : ""}</td>
            <td>${ok ? (result.pqKem ? yes(true, "PQ key exchange") : yes(false, "no PQ key exchange")) : "—"}</td>
            <td>${ok ? (result.cert?.pq ? yes(true, "PQ certificate") : yes(false, "classical certificate")) : "—"}</td>
          </tr>`;
      })
    )
    .join("");

  return `
    <details class="probe-details">
      <summary>See all ${rows.reduce((total, row) => total + (row.live?.results?.length ?? 0), 0)} signatory hostname probes</summary>
      <div class="table-wrap">
        <table class="data-table data-table--compact">
          <thead>
            <tr>
              <th>Company</th>
              <th>Hostname</th>
              <th>Key exchange</th>
              <th>Cert signature</th>
              <th>Next renewal</th>
              <th>Chrome 2027</th>
              <th>Issuer / error</th>
              <th>PQ KEM</th>
              <th>PQ cert</th>
            </tr>
          </thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
    </details>`;
}

function renderCapabilityTable(rows) {
  return rows
    .map(
      (row) => `
      <tr>
        <th scope="row">
          <span class="co">${esc(row.name)}</span>
          <span class="role">${esc(row.role)}${row.core ? "" : "<br />Ninth name in Anthropic’s copy"}</span>
        </th>
        <td data-label="Private PKI today">
          ${badge(row.privatePki.label, statusTone(row.privatePki.level))}
          <span class="cell-note">${esc(row.privatePki.detail)}</span>
        </td>
        <td data-label="Public WebPKI">
          ${badge(row.publicPki.label, publicTone(row.publicPki.level))}
          <span class="cell-note">${esc(row.publicPki.detail)}</span>
        </td>
        <td data-label="Earliest public PQ cert">
          <span class="target">${esc(row.publicPki.target)}</span>
        </td>
        <td data-label="What they shipped">
          <span class="small">${esc(row.detail)}</span>
          <span class="sources">${sourceLinks(row.sources)}</span>
        </td>
      </tr>`
    )
    .join("");
}

function renderHistory(history, max = 8) {
  const entries = history.slice(-60);
  if (entries.length === 0) {
    return `<p class="muted">No history yet.</p>`;
  }

  const width = 720;
  const height = 150;
  const padX = 34;
  const padY = 22;
  const x = (index) =>
    entries.length === 1
      ? width / 2
      : padX + (index * (width - 2 * padX)) / (entries.length - 1);
  const y = (value) => height - padY - (value / max) * (height - 2 * padY);

  const line = (key) =>
    entries
      .map((entry, index) => `${index === 0 ? "M" : "L"}${x(index).toFixed(1)},${y(entry[key]).toFixed(1)}`)
      .join(" ");

  const dots = (key, cls) =>
    entries
      .map(
        (entry, index) =>
          `<circle class="${cls}" cx="${x(index).toFixed(1)}" cy="${y(entry[key]).toFixed(1)}" r="4"><title>${esc(formatDate(entry.date))}: ${entry[key]}/${max}</title></circle>`
      )
      .join("");

  const grid = [0, 4, 8]
    .map(
      (value) =>
        `<line class="grid" x1="${padX}" y1="${y(value)}" x2="${width - padX}" y2="${y(value)}" />
         <text class="axis" x="${padX - 8}" y="${y(value) + 4}" text-anchor="end">${value}</text>`
    )
    .join("");

  const last = entries[entries.length - 1];
  const firstDate = entries[0].date;
  const lastDate = last.date;

  return `
    <figure class="chart">
      <svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Daily count of signatories with post-quantum key exchange versus post-quantum certificates. Latest: ${last.pqKemPrimary} of ${max} with PQ key exchange, ${last.pqCertPrimary} of ${max} with PQ certificates.">
        ${grid}
        <path class="line line--kem" d="${line("pqKemPrimary")}" />
        <path class="line line--cert" d="${line("pqCertPrimary")}" />
        ${dots("pqKemPrimary", "dot dot--kem")}
        ${dots("pqCertPrimary", "dot dot--cert")}
        <text class="axis" x="${padX}" y="${height - 4}">${esc(formatDate(firstDate))}</text>
        <text class="axis" x="${width - padX}" y="${height - 4}" text-anchor="end">${esc(formatDate(lastDate))}</text>
      </svg>
      <figcaption>
        <span class="legend"><i class="swatch swatch--kem"></i>PQ key exchange</span>
        <span class="legend"><i class="swatch swatch--cert"></i>PQ certificate</span>
        <span class="muted">One point per UTC day, last ${entries.length} day${entries.length === 1 ? "" : "s"}.</span>
      </figcaption>
    </figure>`;
}

function renderTimeline() {
  const items = [
    {
      date: "Aug 2024",
      text: "NIST finalises FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA)."
    },
    {
      date: "2025–26",
      text: "Hybrid PQ key exchange becomes the default in major browsers and operating systems (Chrome, Safari, Edge, iOS/macOS 26). AWS, Microsoft, Google and Oracle add ML-DSA to private PKI and key services."
    },
    {
      date: "Feb 2026",
      text: "Chrome publishes a four-stage post-quantum HTTPS authentication roadmap. It is explicitly a multi-year plan, not a switch."
    },
    {
      date: "Jun–Sep 2026",
      text: "Let’s Encrypt, Apple and Cloudflare commit to Merkle Tree Certificates for public TLS. Cloudflare completes an MTC pilot with Chrome."
    },
    {
      date: "2 Dec 2026",
      text: "NSA tells National Security Systems to accelerate immediately. ONCD, NSA and CISA say the new advances do not present an immediate and widespread threat. Eight companies publish a one-sentence joint statement."
    },
    {
      date: "3 Dec 2026",
      text: "Cloudflare moves its full post-quantum target from 2029 to 2027."
    },
    {
      date: "2027",
      text: "Cloudflare targets MTC issuance in Q1. Chrome’s quantum-resistant root programme is expected in 2027. Apple expects MTC operator applications in late summer. Let’s Encrypt targets production MTCs."
    },
    {
      date: "2028",
      text: "Google Trust Services targets Merkle Tree Certificates. Google Cloud targets PQ certificates across products in 2027–28."
    },
    {
      date: "2030–35",
      text: "NIST deprecates quantum-vulnerable algorithms after 2030 and disallows them after 2035. US federal key establishment is due by 2030 and signatures by 2031. CNSA 2.0 is exclusive by 2033; NSA targets full NSS transition by 2035."
    }
  ];

  return items
    .map(
      (item) => `
      <li>
        <span class="timeline__date">${esc(item.date)}</span>
        <span class="timeline__text">${esc(item.text)}</span>
      </li>`
    )
    .join("");
}

function render() {
  return Promise.all([
    fs.readFile(COMPANIES_FILE, "utf8"),
    fs.readFile(ADVOCATES_FILE, "utf8").catch(() => '{"organisations":[]}'),
    fs.readFile(LIVE_FILE, "utf8"),
    fs.readFile(HISTORY_FILE, "utf8").catch(() => "[]")
  ]).then(([companiesRaw, advocatesRaw, liveRaw, historyRaw]) => {
    const meta = JSON.parse(companiesRaw);
    const advocateMeta = JSON.parse(advocatesRaw);
    const live = JSON.parse(liveRaw);
    const history = JSON.parse(historyRaw);

    const metaById = new Map(meta.companies.map((company) => [company.id, company]));
    const liveById = new Map(live.companies.map((company) => [company.id, company]));
    const rows = meta.companies.map((company) => ({
      ...company,
      live: liveById.get(company.id) ?? null
    }));

    const advocateById = new Map((live.advocates ?? []).map((org) => [org.id, org]));
    const advocateRows = (advocateMeta.organisations ?? []).map((organisation) => ({
      ...organisation,
      live: advocateById.get(organisation.id) ?? null
    }));

    const core = rows.filter((row) => row.core);
    const coreCount = core.length;
    const publicPlanCount = core.filter((row) =>
      ["pilot", "committed", "roadmap", "production"].includes(row.publicPki.level)
    ).length;
    const privateShippedCount = core.filter((row) => row.privatePki.level === "ga").length;

    const summary = live.summary;
    const advocateCount = advocateRows.length;
    const advocateKem = summary.advocateKemPrimary ?? 0;
    const advocateCert = summary.advocateCertPrimary ?? 0;
    const chromeClear = summary.chrome2027Primary ?? 0;
    const p256CaCount = summary.p256CaPrimary ?? 0;
    const advChromeClear = summary.advocateChrome2027Primary ?? 0;
    const advP256CaCount = summary.advocateP256CaPrimary ?? 0;
    const classicalPrimary = summary.classicalPrimary ?? 0;
    const classicalP384 = summary.classicalP384 ?? 0;
    const classicalX25519 = summary.classicalX25519 ?? 0;
    const classicalP256 = summary.classicalP256 ?? 0;
    const leafP256 = summary.leafP256Primary ?? 0;
    const advLeafP256 = summary.advocateLeafP256Primary ?? 0;
    const nonPqHosts = summary.nonPqHosts ?? 0;
    const nonPqP384Ok = summary.nonPqP384Ok ?? 0;
    const advocateOk =
      summary.advocateHostsOk === undefined
        ? null
        : summary.advocateHostsOk === summary.advocateHostsChecked;
    const generated = formatUtc(live.generatedAt);
    const probeOk = summary.hostsOk === summary.hostsChecked;
    const last = history[history.length - 1];
    const repoUrl = process.env.GITHUB_REPOSITORY
      ? `https://github.com/${process.env.GITHUB_REPOSITORY}`
      : null;
    const sourceLink = repoUrl
      ? `<a href="${esc(repoUrl)}" target="_blank" rel="noopener noreferrer">Source</a>`
      : "";
    const issueLink = repoUrl
      ? `<a href="${esc(`${repoUrl}/issues`)}" target="_blank" rel="noopener noreferrer">GitHub issue</a>`
      : "GitHub issue";

    const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Post-Quantum HTTPS Reality Check — 8/8 use PQ key exchange, 0/8 use PQ certificates</title>
  <meta name="description" content="Live, daily-checked dashboard: the eight companies that signed the December 2026 post-quantum statement all use post-quantum key exchange, but none serve a post-quantum HTTPS certificate. ${p256CaCount} of ${summary.signatories} still chain to an ECDSA P-256 CA key that Chrome will distrust on 15 March 2027." />
  <meta name="theme-color" content="#0b0f14" />
  <meta property="og:title" content="Post-Quantum HTTPS Reality Check" />
  <meta property="og:description" content="8 of 8 signatories use post-quantum key exchange. 0 of 8 serve a post-quantum HTTPS certificate. ${p256CaCount} of 8 still chain to an ECDSA P-256 CA key that Chrome distrusts from 15 March 2027." />
  <meta property="og:type" content="website" />
  <link rel="stylesheet" href="assets/style.css" />
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Crect width='100' height='100' rx='22' fill='%230b0f14'/%3E%3Ctext x='50' y='69' font-size='54' text-anchor='middle' fill='%2335e0a1'%3E%E2%9C%93%3C/text%3E%3C/svg%3E" />
  <script defer src="assets/app.js"></script>
</head>
<body>
  <a class="skip" href="#main">Skip to content</a>

  <header class="site-header">
    <div class="wrap header-inner">
      <a class="brand" href="./" aria-label="Post-Quantum HTTPS Reality Check home">
        <span class="brand-mark" aria-hidden="true">✓</span>
        <span class="brand-text">PQ HTTPS <span>Reality Check</span></span>
      </a>
      <nav class="nav" aria-label="Sections">
        <a href="#verdict">Verdict</a>
        <a href="#browsers">Browser rules</a>
        <a href="#live">Live check</a>
        <a href="#promoters">Promoters</a>
        <a href="#capability">Roadmap</a>
        <a href="#claims">Claims</a>
        <a href="#timeline">Timeline</a>
        <a href="#method">Method</a>
      </nav>
      <span class="live-pill"><i aria-hidden="true"></i> Updated daily</span>
    </div>
  </header>

  <main id="main">
    <section class="hero wrap" aria-labelledby="hero-title">
      <p class="eyebrow">Fact check · live TLS measurements · public sources</p>
      <h1 id="hero-title">The encryption is post-quantum.<br /><span class="accent">The certificates are not.</span></h1>
      <p class="lede">
        On 2 December 2026, eight technology companies signed a joint statement backing the US government’s call to
        move to post-quantum cryptography. In the same 48 hours, the NSA told national security systems to accelerate,
        and Cloudflare moved its “fully post-quantum” target to 2027.
      </p>
      <p class="lede lede--strong">
        But a post-quantum handshake is not a post-quantum certificate. We probe the signatories’ own HTTPS endpoints
        every day. As of <time datetime="${esc(live.generatedAt)}" data-local-time>${esc(generated)}</time>:
      </p>

      <div class="verdict" id="verdict">
        <div class="verdict-main">
          <div class="verdict-line">
            <span class="verdict-num good">${summary.pqKemPrimary}/${summary.signatories}</span>
            <span>use hybrid post-quantum <strong>key exchange</strong> on their main website.</span>
          </div>
          <div class="verdict-line">
            <span class="verdict-num bad">${summary.pqCertPrimary}/${summary.signatories}</span>
            <span>serve a post-quantum-signed <strong>HTTPS certificate</strong>.</span>
          </div>
          <div class="verdict-line">
            <span class="verdict-num ${chromeClear === summary.signatories ? "good" : "warn"}">${chromeClear}/${summary.signatories}</span>
            <span>are clear of Chrome’s <strong>P-256 CA shutdown</strong> on 15 March 2027.</span>
          </div>
        </div>
        <p class="verdict-note">
          A classic <em>“encrypted but not authenticated post-quantum”</em> gap. The padlock is still classically signed.
          The statement is real; the certificate deployment implied by the headline is not.
        </p>
      </div>

      <div class="badges-row" aria-label="Summary">
        <span class="badge badge--good">PQ key exchange: live</span>
        <span class="badge badge--classical">PQ certificates: not live</span>
        <span class="badge badge--info">Public PQ certs: 2027–28 targets</span>
        <span class="badge badge--warn">Chrome P-256 CA deadline: 15 Mar 2027</span>
        <span class="badge badge--muted">${summary.hostsOk}/${summary.hostsChecked} probes OK</span>
      </div>
    </section>

    <section class="section wrap" aria-labelledby="counters-title">
      <div class="section-head">
        <h2 id="counters-title">The dashboard</h2>
        <p>Four numbers that separate the announcement from the deployment.</p>
      </div>
      <div class="counters">
        <article class="counter counter--good">
          <span class="counter-num">${summary.pqKemPrimary}<span class="counter-den">/${summary.signatories}</span></span>
          <h3>PQ key exchange</h3>
          <p>Signatories whose main site negotiated <span class="mono">X25519MLKEM768</span> in a live TLS 1.3 probe.</p>
        </article>
        <article class="counter counter--bad">
          <span class="counter-num">${summary.pqCertPrimary}<span class="counter-den">/${summary.signatories}</span></span>
          <h3>PQ certificate</h3>
          <p>Signatories whose main site served a certificate signed with ML-DSA, SLH-DSA or an MTC. All were RSA or ECDSA.</p>
        </article>
        <article class="counter counter--warn">
          <span class="counter-num">${publicPlanCount}<span class="counter-den">/${coreCount}</span></span>
          <h3>Public PQ cert plan</h3>
          <p>Signatories with a public PQ certificate pilot, policy commitment or roadmap. None is in production.</p>
        </article>
        <article class="counter counter--info">
          <span class="counter-num">${privateShippedCount}<span class="counter-den">/${coreCount}</span></span>
          <h3>Private PKI shipped</h3>
          <p>Signatories already issuing PQ certificates inside private PKI: Amazon, Cloudflare and Microsoft.</p>
        </article>
      </div>
      <p class="footnote">
        Counts use the eight companies named in OpenAI’s copy of the statement. Meta appears in Anthropic’s copy and is
        shown separately below. “PQ certificate” means the certificate’s signature algorithm, not the key exchange.
      </p>
    </section>

    <section class="section wrap" aria-labelledby="explain-title">
      <div class="section-head">
        <h2 id="explain-title">The distinction that matters</h2>
        <p>Two different jobs. Two different migration clocks.</p>
      </div>
      <div class="explain">
        <article class="explain-card">
          <div class="explain-icon explain-icon--good" aria-hidden="true">↔</div>
          <h3>Key exchange <span class="badge badge--good">deployed</span></h3>
          <p>
            Agreeing on a shared secret for this session. Hybrid <span class="mono">X25519MLKEM768</span> combines a
            classical curve with ML-KEM. Breaking it requires breaking both.
          </p>
          <p class="muted">
            Protects against “harvest now, decrypt later”. This is what “post-quantum HTTPS” usually means today — and
            it is genuinely live at all eight companies.
          </p>
        </article>
        <article class="explain-card">
          <div class="explain-icon explain-icon--bad" aria-hidden="true">▣</div>
          <h3>Certificate <span class="badge badge--classical">not deployed</span></h3>
          <p>
            Proving the site is who it claims to be. The certificate is signed by a CA with RSA or ECDSA. A future
            quantum computer could forge that signature and impersonate the site.
          </p>
          <p class="muted">
            Replacing it needs a new public-key infrastructure: ML-DSA chains are huge, so the web is moving to Merkle
            Tree Certificates (MTCs) that amortise one PQ signature across many certificates.
          </p>
        </article>
      </div>
      <div class="callout">
        <strong>Why the gap is deliberate.</strong> Recorded traffic can be decrypted later, so confidentiality needed
        to move first. A forged certificate only affects future connections, so authentication could move second. The
        December 2026 warning compressed that second phase — but did not complete it.
      </div>
    </section>

    <section class="section wrap" id="browsers" aria-labelledby="browsers-title">
      <div class="section-head">
        <h2 id="browsers-title">What the browsers now require</h2>
        <p>
          On 3 December 2026, Chrome and Mozilla both moved the goalposts. These are the conditions a public HTTPS
          site now has to meet — and whether this page actually measures each one.
        </p>
      </div>
      <div class="explain">
        <article class="explain-card">
          <div class="explain-icon explain-icon--bad" aria-hidden="true">⌛</div>
          <h3>Chrome: P-256 CA deadline <span class="badge badge--bad">15 Mar 2027</span></h3>
          <p>
            Chrome intends to stop trusting <strong>CA keys using ECDSA P-256</strong> (<span class="mono">secp256r1</span>).
            A site whose chain contains a P-256 CA key gets a full-page interstitial after that date, even if its leaf
            certificate is RSA or P-384.
          </p>
          <p class="muted">
            The replacement should chain to a CA that does not use P-256, ideally one that is CNSA 1.0 compliant.
            This is a CA-key test, not a leaf-key test. Chrome separately <em>encourages</em> moving the server’s own
            leaf key off P-256; that is advisory and is shown in the key column, not in the 2027 cutoff.
          </p>
          <p class="sources">
            <a href="https://blog.google/security/keeping-https-connections-safe-in-chrome/" target="_blank" rel="noopener noreferrer">Chrome Security blog, 3 Dec 2026</a>
          </p>
        </article>
        <article class="explain-card">
          <div class="explain-icon explain-icon--good" aria-hidden="true">↔</div>
          <h3>Firefox: hybrid first, P-384 next <span class="badge badge--good">live policy</span></h3>
          <p>
            Firefox prefers <span class="mono">X25519MLKEM768</span>. Where hybrid is unavailable it will rank
            <strong>P-384 ahead of X25519 and P-256</strong>. It has post-quantum authentication for private PKI, but
            there is still no publicly trusted PQ certificate authority.
          </p>
          <p class="muted">
            Mozilla also recommends ACME, so certificates can be replaced quickly when the Web PKI changes. MTC is the
            stated path to public PQ authentication.
          </p>
          <p class="sources">
            <a href="https://blog.mozilla.org/en/mozilla/post-quantum-transition/" target="_blank" rel="noopener noreferrer">Mozilla, 3 Dec 2026</a>
          </p>
        </article>
      </div>
      <div class="counters counters--browser">
        <article class="counter counter--good">
          <span class="counter-num">${chromeClear}<span class="counter-den">/${summary.signatories}</span></span>
          <h3>Chrome-clear signatories</h3>
          <p>No ECDSA P-256 CA key in the served chain. ${p256CaCount} of ${summary.signatories} still have one and need a reissue.</p>
        </article>
        <article class="counter counter--info">
          <span class="counter-num">${advChromeClear}<span class="counter-den">/${advocateCount}</span></span>
          <h3>Chrome-clear promoters</h3>
          <p>The same test for the agencies, standards bodies and vendors. ${advP256CaCount} of ${advocateCount} still chain to a P-256 CA key.</p>
        </article>
        <article class="counter counter--warn">
          <span class="counter-num">${classicalPrimary}<span class="counter-den">/${summary.signatories}</span></span>
          <h3>No hybrid on primary host</h3>
          <p>Signatories falling back to classical key exchange. Across all probes: ${classicalP384} P-384, ${classicalX25519} X25519, ${classicalP256} P-256.</p>
        </article>
      </div>
      <div class="table-wrap">
        <table class="data-table condition-table">
          <thead>
            <tr>
              <th scope="col">Condition</th>
              <th scope="col">Set by</th>
              <th scope="col">How this page checks it</th>
              <th scope="col">Result now</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <th scope="row">Hybrid PQ key exchange (<span class="mono">X25519MLKEM768</span>)</th>
              <td data-label="Set by">Chrome recommends; Firefox prefers</td>
              <td data-label="How this page checks it">Negotiated TLS group in a live handshake</td>
              <td data-label="Result now">${summary.pqKemPrimary}/${summary.signatories} signatories · ${advocateKem}/${advocateCount} promoters</td>
            </tr>
            <tr>
              <th scope="row">Public PQ certificate (ML-DSA, SLH-DSA or MTC)</th>
              <td data-label="Set by">Chrome and Mozilla: not yet available</td>
              <td data-label="How this page checks it">Outer signature OID on the leaf and every served chain certificate</td>
              <td data-label="Result now">${summary.pqCertPrimary}/${summary.signatories} signatories · ${advocateCert}/${advocateCount} promoters</td>
            </tr>
            <tr>
              <th scope="row">No ECDSA P-256 CA key after 15 Mar 2027</th>
              <td data-label="Set by">Chrome</td>
              <td data-label="How this page checks it">Public-key curve of every CA certificate in the served chain</td>
              <td data-label="Result now">${chromeClear}/${summary.signatories} clear · ${p256CaCount} need reissue</td>
            </tr>
            <tr>
              <th scope="row">Server key moved off ECDSA P-256 <span class="tag">advisory</span></th>
              <td data-label="Set by">Chrome strongly encourages</td>
              <td data-label="How this page checks it">Public-key curve of the leaf certificate</td>
              <td data-label="Result now">${leafP256}/${summary.signatories} signatories · ${advLeafP256}/${advocateCount} promoters use a P-256 leaf key</td>
            </tr>
            <tr>
              <th scope="row">Replacement CA is CNSA 1.0-grade</th>
              <td data-label="Set by">Chrome: “ideally”</td>
              <td data-label="How this page checks it">Not scored. Key size and curve are shown in each row; CNSA 1.0 is a suite, not a browser trust rule.</td>
              <td data-label="Result now">Advisory only</td>
            </tr>
            <tr>
              <th scope="row">P-384 fallback where hybrid is unavailable</th>
              <td data-label="Set by">Mozilla</td>
              <td data-label="How this page checks it">Negotiated group on non-PQ probes, plus a forced TLS 1.2 P-384 handshake</td>
              <td data-label="Result now">${classicalP384} P-384 · ${classicalX25519} X25519 · ${classicalP256} P-256; ${nonPqP384Ok}/${nonPqHosts} non-PQ hosts accept TLS 1.2 P-384</td>
            </tr>
            <tr>
              <th scope="row">MTC support for public PQ authentication</th>
              <td data-label="Set by">Chrome and Mozilla</td>
              <td data-label="How this page checks it">Not a server property; tracked in the roadmap table below</td>
              <td data-label="Result now">Cloudflare Q1 2027 · Apple late summer 2027 · Google 2028</td>
            </tr>
            <tr>
              <th scope="row">ACME / automated certificate lifecycle</th>
              <td data-label="Set by">Mozilla recommends</td>
              <td data-label="How this page checks it">Not remotely observable from a TLS handshake; not scored</td>
              <td data-label="Result now">Operator action — see caveats</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p class="footnote">
        The Chrome test inspects the <em>served</em> chain. Servers often omit the root, so a P-256 root that is not sent
        would not be detected. “Chrome-clear” means no P-256 CA key appeared in the certificates the server sent, not a
        guarantee about the full path in Chrome’s root store.
      </p>
    </section>

    <section class="section wrap" id="live" aria-labelledby="live-title">
      <div class="section-head">
        <h2 id="live-title">Live check: their own front doors</h2>
        <p>
          One TLS 1.3 handshake per primary hostname, from GitHub Actions, with a modern OpenSSL 3.5 client. Certificate
          trust is not graded; the served signature algorithm, validity window and SHA-256 fingerprint are read directly
          from the DER bytes.
        </p>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Company</th>
              <th scope="col">Host probed</th>
              <th scope="col">Key exchange</th>
              <th scope="col">Certificate signature</th>
              <th scope="col">Validity</th>
              <th scope="col">Chrome 2027</th>
              <th scope="col">Issued by / evidence</th>
            </tr>
          </thead>
          <tbody>${renderPrimaryTable(rows.filter((row) => row.core))}</tbody>
        </table>
      </div>
      ${renderAllProbes(rows)}
      <p class="footnote">
        Probe time: ${esc(generated)}. We probe three hostnames per company; the table above shows the primary.
        A handshake can terminate at a CDN or edge provider rather than the company’s own origin. That still tells you
        what a browser sees at the front door; it does not describe every internal system. Amazon’s apex
        <span class="mono">amazon.com</span> still negotiates classical <span class="mono">X25519</span>;
        <span class="mono">www.amazon.com</span> and <span class="mono">aws.amazon.com</span> negotiate the hybrid group.
      </p>
    </section>

    <section class="section wrap" id="promoters" aria-labelledby="promoters-title">
      <div class="section-head">
        <h2 id="promoters-title">Do the promoters use it?</h2>
        <p>
          The eight signatories are not the only organisations promoting the transition. We also probe
          ${advocateCount} government, standards, browser, vendor, community and media sites that publish post-quantum
          guidance or promote post-quantum products — including the NSA, the White House ONCD, CISA and NIST.
        </p>
      </div>
      <div class="counters counters--promoters">
        <article class="counter counter--good">
          <span class="counter-num">${advocateKem}<span class="counter-den">/${advocateCount}</span></span>
          <h3>PQ key exchange</h3>
          <p>Promoters whose primary host negotiated <span class="mono">X25519MLKEM768</span> in the same TLS 1.3 probe.</p>
        </article>
        <article class="counter counter--bad">
          <span class="counter-num">${advocateCert}<span class="counter-den">/${advocateCount}</span></span>
          <h3>PQ certificate</h3>
          <p>Promoters serving a post-quantum-signed certificate. Every leaf so far is RSA or ECDSA.</p>
        </article>
        <article class="counter counter--info">
          <span class="counter-num">${summary.advocateHostsOk ?? "—"}<span class="counter-den">/${summary.advocateHostsChecked ?? "—"}</span></span>
          <h3>Probes OK</h3>
          <p>Hostnames checked across government, standards and vendor sites. Failures are shown, not hidden.</p>
        </article>
      </div>
      <div class="table-wrap">
        <table class="data-table data-table--wide">
          <thead>
            <tr>
              <th scope="col">Organisation</th>
              <th scope="col">Host probed</th>
              <th scope="col">Key exchange</th>
              <th scope="col">Certificate signature</th>
              <th scope="col">Validity</th>
              <th scope="col">Chrome 2027</th>
              <th scope="col">Issued by / evidence</th>
            </tr>
          </thead>
          <tbody>${renderPromoterTable(advocateRows)}</tbody>
        </table>
      </div>
      <p class="footnote">
        Probe time: ${esc(generated)}. This is a curated, representative list, not every site that uses the phrase
        “post-quantum”. Government and standards bodies are included because they publish the migration rules; vendors,
        community projects and media sites are included because they promote it. Promoter results are excluded from the eight-signatory counters
        and from the daily trend chart. ${advocateOk === null ? "" : advocateOk ? `All ${summary.advocateHostsChecked} promoter probes succeeded.` : `${summary.advocateHostsFailed} promoter probe(s) failed.`}
      </p>
    </section>

    <section class="section wrap" id="capability" aria-labelledby="cap-title">
      <div class="section-head">
        <h2 id="cap-title">What they have actually shipped</h2>
        <p>
          Curated from primary sources, last reviewed ${esc(formatDate(meta.asOf))}. “Private PKI” means internal or customer-owned
          certificate hierarchies — useful, but not a browser-trusted public HTTPS certificate.
        </p>
      </div>
      <div class="table-wrap">
        <table class="data-table data-table--wide">
          <thead>
            <tr>
              <th scope="col">Company</th>
              <th scope="col">Private PKI today</th>
              <th scope="col">Public WebPKI status</th>
              <th scope="col">Earliest public PQ cert</th>
              <th scope="col">What they shipped / source</th>
            </tr>
          </thead>
          <tbody>${renderCapabilityTable(rows)}</tbody>
        </table>
      </div>
      <div class="callout callout--warn">
        <strong>Read the labels carefully.</strong> “GA” means generally available, not universally supported. Microsoft’s
        ML-DSA AD CS support requires a new parallel CA hierarchy. AWS’s ML-DSA support is in Private CA. Oracle’s own
        documentation recommends self-signed ML-DSA certificates for testing because public CAs do not yet issue them.
      </div>
    </section>

    <section class="section wrap" aria-labelledby="trend-title">
      <div class="section-head">
        <h2 id="trend-title">Daily trend</h2>
        <p>This chart fills in as the scheduled workflow runs. A flat red line at zero is the story.</p>
      </div>
      ${renderHistory(history, coreCount)}
      <p class="footnote">
        History is committed to the repository, so the trend survives beyond the last deployment.
        ${last ? `Latest snapshot: ${esc(formatDate(last.date))}.` : ""}
      </p>
    </section>

    <section class="section wrap" id="claims" aria-labelledby="claims-title">
      <div class="section-head">
        <h2 id="claims-title">Claim check</h2>
        <p>What the three headlines get right — and the one thing they imply that is not true yet.</p>
      </div>

      <div class="claim-cards">
        <article class="claim-card">
          <span class="badge badge--good">Mostly true</span>
          <h3>“NSA advises immediate transition to post-quantum cryptography”</h3>
          <p>
            True for <strong>US National Security Systems</strong>. The NSA told NSS owners, operators and vendors to make
            CNSA 2.0 the priority now and a requirement in new purchases. A technical advisory adds concrete steps:
            TLS 1.3, PQ settings, PQ-capable CAs and trust roots, reissued certificates.
          </p>
          <p class="muted">
            It is not a blanket order for every organisation. The same-day ONCD/NSA/CISA statement says the new advances
            “do not present an immediate and widespread threat to that cryptography.”
          </p>
          <p class="sources">
            <a href="https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/" target="_blank" rel="noopener noreferrer">NSA press release</a>
            <a href="https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF" target="_blank" rel="noopener noreferrer">Technical advisory (PDF)</a>
            <a href="https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/" target="_blank" rel="noopener noreferrer">ONCD/NSA/CISA statement</a>
          </p>
        </article>

        <article class="claim-card">
          <span class="badge badge--warn">True as a target</span>
          <h3>“Cloudflare will be fully post-quantum in 2027”</h3>
          <p>
            Cloudflare moved its full post-quantum target from <strong>2029 to 2027</strong> on 3 December 2026. The
            milestones are explicit: PQ-capable key systems by end-2026, MTC issuance readiness in Q1 2027, PQ JWT/TLS/SSH
            in Q2 2027, and all products plus internal infrastructure by end-2027.
          </p>
          <p class="muted">
            “Fully” is a company target, not an audited fact. Cloudflare says 73% of human connections to its network are
            already PQ-encrypted, but its own public certificate is still classically signed today.
          </p>
          <p class="sources">
            <a href="https://blog.cloudflare.com/project-quantum-leap/" target="_blank" rel="noopener noreferrer">Project Quantum Leap</a>
            <a href="https://radar.cloudflare.com/post-quantum" target="_blank" rel="noopener noreferrer">Cloudflare Radar</a>
          </p>
        </article>

        <article class="claim-card">
          <span class="badge badge--good">True</span>
          <h3>“A joint statement from Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle”</h3>
          <p>
            Published on 2 December 2026 on OpenAI’s and Anthropic’s sites. It says the companies “strongly support” the
            US guidance and are “working to support organizations and governments in implementing this change.”
          </p>
          <p class="muted">
            It is one sentence. It contains no deadline, no technical commitment and no mention of certificates.
            Anthropic’s copy also lists <strong>Meta</strong>; OpenAI’s copy lists eight. Signing is not shipping.
          </p>
          <p class="sources">
            <a href="https://openai.com/index/joint-statement-post-quantum-cryptography/" target="_blank" rel="noopener noreferrer">OpenAI copy</a>
            <a href="https://www.anthropic.com/news/joint-statement-post-quantum-cryptography" target="_blank" rel="noopener noreferrer">Anthropic copy</a>
          </p>
        </article>
      </div>

      <div class="table-wrap claim-table-wrap">
        <table class="data-table claim-table">
          <thead>
            <tr>
              <th scope="col">The implied claim</th>
              <th scope="col">Verdict</th>
              <th scope="col">What the record shows</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <th scope="row">“These companies implement post-quantum HTTPS certificates.”</th>
              <td data-label="Verdict">${badge("False today", "bad")}</td>
              <td data-label="What the record shows">
                ${summary.pqCertPrimary} of ${summary.signatories} primary domains served a PQ-signed certificate. In
                the full ${summary.hostsOk}-host probe (eight signatories plus Meta), every leaf certificate was RSA or
                ECDSA. PQ certificates exist in <em>private</em> PKI at AWS, Cloudflare and Microsoft; public MTCs are
                targeted for 2027–28.
              </td>
            </tr>
            <tr>
              <th scope="row">“Post-quantum HTTPS” means the certificate is post-quantum.</th>
              <td data-label="Verdict">${badge("False", "bad")}</td>
              <td data-label="What the record shows">
                In practice it usually means the <em>key exchange</em> is hybrid post-quantum. That protects
                confidentiality, not identity. The certificate’s signature is a separate algorithm and a separate
                migration.
              </td>
            </tr>
            <tr>
              <th scope="row">“The migration is basically done.”</th>
              <td data-label="Verdict">${badge("False", "bad")}</td>
              <td data-label="What the record shows">
                Key exchange is broadly deployed; public-key authentication is not. Chrome’s own roadmap calls full PQ
                authentication a “far-future” stage. NIST does not disallow quantum-vulnerable signatures until 2035.
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="section wrap" id="timeline" aria-labelledby="timeline-title">
      <div class="section-head">
        <h2 id="timeline-title">Timeline: announcement vs deployment</h2>
        <p>Self-reported targets and government deadlines, in order.</p>
      </div>
      <ol class="timeline">${renderTimeline()}</ol>
      <p class="footnote">
        Sources: NIST IR 8547, NSA CNSA 2.0, Cloudflare, Google Cloud, Chrome, Apple Root Program, Let’s Encrypt,
        Microsoft and AWS. Targets can slip; this page re-checks the live facts daily and the curated facts on each
        review.
      </p>
    </section>

    <section class="section wrap" aria-labelledby="action-title">
      <div class="section-head">
        <h2 id="action-title">What to do with this</h2>
        <p>Practical takeaways for the people who actually run websites.</p>
      </div>
      <div class="actions">
        <article>
          <h3>1. Separate the two projects</h3>
          <p>Put “enable hybrid PQ key exchange” and “migrate certificate authentication” on different plans with
          different owners. The first is largely a config/CDN upgrade; the second is a PKI and automation project.</p>
        </article>
        <article>
          <h3>2. Turn on TLS 1.3 + hybrid KEM now</h3>
          <p>If you are behind Cloudflare, Fastly, Akamai, AWS or Google Cloud, check whether
          <span class="mono">X25519MLKEM768</span> is already negotiated. Measure it; don’t assume it.</p>
        </article>
        <article>
          <h3>3. Inventory certificates and crypto</h3>
          <p>Find every public and private CA, HSM, code-signing key, VPN, JWT issuer and firmware root. The hard part
          is usually the long-lived, embedded and manual systems — not the web front door.</p>
        </article>
        <article>
          <h3>4. Test ML-DSA in private PKI</h3>
          <p>AWS Private CA and Windows Server 2025 AD CS can issue ML-DSA certificates today. Build a parallel
          hierarchy, test OCSP/CRL and client compatibility, and keep it out of production until clients are ready.</p>
        </article>
        <article>
          <h3>5. Plan for MTCs and short lifetimes</h3>
          <p>Public PQ certificates are converging on Merkle Tree Certificates with very short validity. Automate
          issuance with ACME or equivalent; manual certificate handling will not keep up.</p>
        </article>
        <article>
          <h3>6. Ask vendors for dates, not adjectives</h3>
          <p>“PQ-ready” is not a date. Ask: which root program, which certificate format, which client versions, which
          CA, and when can I get a browser-trusted PQ certificate?</p>
        </article>
      </div>
      <div class="callout callout--danger">
        <strong>Don’t panic-buy cryptography.</strong> The December 2026 research does not break deployed ML-KEM or
        ML-DSA in any practical sense, according to CIRG, Cloudflare and the UK NCSC. The urgent action is migration
        planning and inventory — especially for data that must stay secret for years — not ripping out working
        cryptography this week.
      </div>
    </section>

    <section class="section wrap" id="method" aria-labelledby="method-title">
      <div class="section-head">
        <h2 id="method-title">Method, limits and sources</h2>
        <p>Enough detail to reproduce or challenge the numbers.</p>
      </div>
      <div class="method">
        <div>
          <h3>Live probe</h3>
          <ul>
            <li>Node.js 24 / OpenSSL 3.5, TLS 1.3 only, SNI set to the hostname.</li>
            <li>Key exchange: <span class="mono">getEphemeralKeyInfo().name</span>; PQ when it contains <span class="mono">MLKEM</span>.</li>
            <li>Certificate: outer signature OID parsed from DER for the leaf and every chain certificate. PQ when it is ML-DSA, SLH-DSA or an MTC OID.</li>
            <li>Renewed / next renewal are the certificate’s <span class="mono">notBefore</span> and <span class="mono">notAfter</span> dates. The leaf PEM is saved once per SHA-256 fingerprint under <span class="mono">data/certs/</span> and linked from each row.</li>
            <li>Chrome 2027: the public-key curve of every CA certificate in the served chain. A CA key on <span class="mono">prime256v1</span> / <span class="mono">secp256r1</span> is flagged. A P-256 <em>leaf</em> key is recorded separately as advisory, because Chrome’s trust cutoff is about CA keys.</li>
            <li>Firefox fallback: non-hybrid handshakes are classified as P-384, X25519, P-256 or other from the negotiated group. Non-PQ hosts also get a forced TLS 1.2 handshake offering only <span class="mono">secp384r1</span>.</li>
            <li>Same probe for ${advocateCount} curated government, standards, browser, vendor, community and media promoters, ${summary.advocateHostsChecked ?? "—"} hostnames in total.</li>
            <li>Up to three attempts per host; one fallback handshake without the TLS 1.3 pin. No HTTP request is made.</li>
            <li>Trust is not graded. The page reports what the server actually sent, not whether your device trusts it.</li>
          </ul>
        </div>
        <div>
          <h3>Limits</h3>
          <ul>
            <li>Three hostnames per signatory and one or two per promoter; the headline counters use the primary host. A CDN edge may terminate TLS, not the organisation’s origin.</li>
            <li>A point-in-time measurement from GitHub Actions’ network, once per day.</li>
            <li>One client profile. A server could serve a different certificate to a different client.</li>
            <li>“Renewed” and “next renewal” are validity bounds, not a promise about when a CA will replace the certificate.</li>
            <li>“Chrome-clear” inspects the served chain. Servers often omit the root, so a P-256 root that is not sent is not detected.</li>
            <li>ACME readiness cannot be inferred from a TLS handshake, so it is listed as an operator action and not scored.</li>
            <li>“Fully post-quantum”, “73%” and roadmap dates are self-reported claims, not independently audited.</li>
            <li>Curated product facts are reviewed manually; the live numbers are automatic.</li>
          </ul>
        </div>
      </div>

      <h3 class="subhead">Primary sources</h3>
      <ul class="source-list">
        <li><a href="https://openai.com/index/joint-statement-post-quantum-cryptography/" target="_blank" rel="noopener noreferrer">Joint statement (OpenAI, 2 Dec 2026)</a></li>
        <li><a href="https://www.anthropic.com/news/joint-statement-post-quantum-cryptography" target="_blank" rel="noopener noreferrer">Joint statement (Anthropic copy, lists Meta)</a></li>
        <li><a href="https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/" target="_blank" rel="noopener noreferrer">NSA: immediate transition for NSS</a></li>
        <li><a href="https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/" target="_blank" rel="noopener noreferrer">ONCD/NSA/CISA: recent advances</a></li>
        <li><a href="https://blog.cloudflare.com/project-quantum-leap/" target="_blank" rel="noopener noreferrer">Cloudflare: fully post-quantum in 2027</a></li>
        <li><a href="https://blog.cloudflare.com/pq-ca-with-mtcs/" target="_blank" rel="noopener noreferrer">Cloudflare: PQ CA with MTCs</a></li>
        <li><a href="https://blog.cloudflare.com/post-quantum-authentication-to-origins/" target="_blank" rel="noopener noreferrer">Cloudflare: PQ authentication to origins</a></li>
        <li><a href="https://www.chromium.org/Home/chromium-security/post-quantum-auth-roadmap/" target="_blank" rel="noopener noreferrer">Chrome: PQ HTTPS authentication roadmap</a></li>
        <li><a href="https://blog.google/security/keeping-https-connections-safe-in-chrome/" target="_blank" rel="noopener noreferrer">Chrome: P-256 CA deadline, 3 Dec 2026</a></li>
        <li><a href="https://blog.mozilla.org/en/mozilla/post-quantum-transition/" target="_blank" rel="noopener noreferrer">Mozilla: accelerating the PQ transition, 3 Dec 2026</a></li>
        <li><a href="https://cloud.google.com/blog/products/identity-security/pqc-in-plaintext-google-clouds-post-quantum-cryptography-roadmap" target="_blank" rel="noopener noreferrer">Google Cloud: PQC roadmap (Aug 2026)</a></li>
        <li><a href="https://postquantum.com/security-pqc/apple-mtc-policy-post-quantum/" target="_blank" rel="noopener noreferrer">Apple MTC policy analysis (Sep 2026)</a></li>
        <li><a href="https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/ml-dsa-overview" target="_blank" rel="noopener noreferrer">Microsoft: ML-DSA in AD CS</a></li>
        <li><a href="https://github.com/TrustedRootProgram/Program-Requirements/blob/main/PQC%20Pilot%20Program.md" target="_blank" rel="noopener noreferrer">Microsoft: PQC root pilot requirements</a></li>
        <li><a href="https://aws.amazon.com/about-aws/whats-new/2025/11/aws-private-ca-post-quantum-digital-certificates/" target="_blank" rel="noopener noreferrer">AWS Private CA: ML-DSA certificates</a></li>
        <li><a href="https://docs.oracle.com/en/database/oracle/oracle-database/19/dbseg/post-quantum-cryptography-reference.html" target="_blank" rel="noopener noreferrer">Oracle Database: PQC reference</a></li>
        <li><a href="https://letsencrypt.org/2026/06/03/pq-certs" target="_blank" rel="noopener noreferrer">Let’s Encrypt: PQ certificates plan</a></li>
        <li><a href="https://csrc.nist.gov/pubs/ir/8547/final" target="_blank" rel="noopener noreferrer">NIST IR 8547: PQC transition</a></li>
        <li><a href="https://www.nsa.gov/resources/cnsa-suite/" target="_blank" rel="noopener noreferrer">NSA: CNSA 2.0 timeline</a></li>
        <li><a href="https://cirg.org/statements/1/" target="_blank" rel="noopener noreferrer">CIRG: initial assessment</a></li>
        <li><a href="https://blog.cloudflare.com/pq-is-still-safe/" target="_blank" rel="noopener noreferrer">Cloudflare: PQ is still safe</a></li>
      </ul>
      <p class="footnote">
        This is an independent public-interest dashboard. It is not affiliated with any signatory, the US government or
        any certificate authority. Corrections and source suggestions are welcome via ${issueLink}.
      </p>
    </section>
  </main>

  <footer class="site-footer">
    <div class="wrap footer-inner">
      <div>
        <strong>PQ HTTPS Reality Check</strong>
        <p class="muted">Live facts, public sources, no tracking.</p>
      </div>
      <div class="footer-meta">
        <p>Last probe: <time datetime="${esc(live.generatedAt)}">${esc(generated)}</time></p>
        <p>
          <a href="data/live.json">Raw JSON</a>
          <span aria-hidden="true">·</span><a href="data/certs/index.json">Certificate evidence</a>
          ${sourceLink ? `<span aria-hidden="true">·</span>${sourceLink}` : ""}
        </p>
        <p class="muted">
          ${probeOk ? `All ${summary.hostsChecked} probes succeeded.` : `${summary.hostsFailed} probe(s) failed; counts use successful probes only.`}
        </p>
      </div>
    </div>
  </footer>
</body>
</html>
`;

    return html;
  });
}

const html = await render();
await fs.mkdir(path.dirname(OUTPUT_FILE), { recursive: true });
await fs.writeFile(OUTPUT_FILE, html, "utf8");
console.error(`Wrote ${path.relative(ROOT, OUTPUT_FILE)} (${(html.length / 1024).toFixed(1)} KiB)`);
