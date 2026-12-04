# PQ HTTPS Reality Check

A public dashboard that separates two things the December 2026 headlines blurred:

- **Post-quantum key exchange** — hybrid `X25519MLKEM768` in the TLS handshake.
- **Post-quantum certificate signatures** — an ML-DSA, SLH-DSA or Merkle Tree Certificate authenticating the site.

The eight companies named in OpenAI's copy of the [joint statement](https://openai.com/index/joint-statement-post-quantum-cryptography/) all negotiate hybrid post-quantum key exchange on their primary website. **None serves a post-quantum-signed HTTPS certificate.** That gap is the story.

The dashboard also probes **20 government, standards, browser, vendor, community and media sites that promote PQC** — including the NSA, the White House ONCD, CISA, NIST, UK NCSC, ENISA, BSI, ANSSI, ACSC, ETSI, Mozilla and major PQC vendors. All 20 negotiate hybrid PQ key exchange; none serves a PQ certificate.

On 3 December 2026 Chrome and Mozilla tightened the rules again. The page now also checks **Chrome's 15 March 2027 distrust of ECDSA P-256 CA keys** and **Mozilla's P-384 fallback ranking**. As of the latest run, 5 of the 8 signatories have no P-256 CA key in their served chain; Cloudflare, Google and OpenAI still chain through a GTS `WE1`/`WE2` P-256 intermediate and need a reissue.

Live page: deploy `site/` with GitHub Pages (see below).

## What the page contains

- Counter cards for key exchange, certificates, public PQ certificate plans and private PKI shipped.
- A per-company table with the negotiated TLS group, parsed certificate signature, validity dates, issuer and key type.
- A promoter table covering the agencies, standards bodies and vendors that publish PQC guidance or sell PQC products, with the same live measurements.
- A **browser-rules** section: Chrome's P-256 CA deadline, Firefox's P-384 fallback policy, a condition-by-condition check matrix, and counters for how many sites are clear.
- A per-row **Chrome 2027** verdict based on the public-key curve of every CA certificate in the served chain.
- A SHA-256 fingerprint for every leaf certificate, linked to the saved PEM certificate in `site/data/certs/` as public evidence.
- An expandable table of every signatory hostname probed.
- A curated capability table covering private PKI, public WebPKI status and earliest public PQ certificate targets, with primary-source links.
- Claim-by-claim fact checks of the NSA, Cloudflare and joint-statement headlines.
- A daily trend chart built from committed history snapshots.
- Methodology, limits and a source list.

## How the live check works

`scripts/check.mjs` opens a TLS 1.3 connection to three first-party hostnames per company (27 in total, including Meta), plus 30 hostnames across 20 promoter organisations:

1. Reads the negotiated key-exchange group with `socket.getEphemeralKeyInfo()`. It counts as PQ when the name contains `MLKEM`. Non-hybrid handshakes are classified as P-384, X25519, P-256 or other, matching Mozilla's fallback ranking.
2. Parses the leaf certificate's DER bytes to get the outer `signatureAlgorithm` OID. It also walks the served chain. PQ means ML-DSA, SLH-DSA or an MTC OID.
3. Reads the public-key curve and size of every certificate in the chain. Any **CA** certificate (depth > 0) using `prime256v1` / `secp256r1` is flagged for Chrome's 15 March 2027 deadline. A P-256 leaf key is recorded separately as Chrome's advisory recommendation, not as part of the trust cutoff.
4. On hosts without hybrid PQ, runs a forced TLS 1.2 handshake that offers only `secp384r1`, to test Mozilla's recommended fallback.
5. Retries up to three times, with one fallback handshake that does not pin TLS 1.3.
6. Saves the leaf certificate once per unique SHA-256 fingerprint under `site/data/certs/`, with a public `index.json` recording the first and last time it was seen, every hostname that served it, its validity window and its issuer.
7. Writes `site/data/live.json` and appends one snapshot per UTC day to `site/data/history.json`.

No HTTP request is made, and certificate trust is not graded. The probe reports what the server actually sent. A CDN edge may terminate TLS rather than the company's origin.

`scripts/build.mjs` renders `site/index.html` from the curated `data/companies.json` plus the latest live and history JSON. There are no runtime dependencies.

## Run it locally

You need **Node.js 24 or newer** (OpenSSL 3.5, which knows `X25519MLKEM768`). Node 22 will handshake but cannot negotiate or report the hybrid group.

```sh
npm run check   # probe 57 hostnames, write live.json + history.json
npm run build   # render site/index.html
npm run update  # both
```

Preview the static site:

```sh
python3 -m http.server 8765 -d site
# http://localhost:8765
```

## Daily updates and deployment

`.github/workflows/update.yml` runs at **06:17 UTC every day**, and on manual dispatch or a push that changes the data, scripts, styles or workflow.

The job:

1. Probes the endpoints and rebuilds the page on Node 24.
2. Commits `site/index.html`, the live and history JSON, and new leaf certificates under `site/data/certs/` back to `main` when they change.
3. Uploads `site/` as a Pages artifact and deploys it with the official GitHub Pages actions.

### One-time GitHub setup

1. Push this repository to GitHub.
2. Open **Settings → Pages** and set **Source** to **GitHub Actions**.
3. Run **Actions → Refresh live data and deploy → Run workflow** once.

If `main` is protected, allow GitHub Actions to push to it or replace the commit step with a pull request.

The workflow needs `contents: write` (to commit history), `pages: write` and `id-token: write` (to deploy). These are declared in the workflow.

## Files

```text
data/companies.json          curated companies, roles, roadmap and sources
data/advocates.json          curated promoter list: government, standards, browsers and vendors
scripts/check.mjs            live TLS probe and history writer
scripts/build.mjs            dependency-free static renderer
site/index.html              generated dashboard
site/assets/style.css        design system and responsive layout
site/assets/app.js           local-time enhancement only
site/data/live.json          latest probe output
site/data/history.json       daily snapshots
site/data/certs/*.pem        deduplicated leaf certificate evidence
site/data/certs/index.json   fingerprint, validity, issuer and host list
.github/workflows/update.yml daily probe, commit and Pages deploy
```

## Caveats

- Three hostnames per company, one client profile, one point in time per day. Different clients can receive different certificates.
- “Renewed” is the certificate's `notBefore` date and “Next renewal” is `notAfter`. These are validity bounds, not a guarantee about when a CA will actually renew or replace the certificate.
- Certificate files are saved once per unique SHA-256 fingerprint. Old certificates remain in the evidence directory after rotation.
- “Chrome 2027 clear” inspects the **served** chain. Servers often omit the root, so a P-256 root that is not sent is not detected. Chrome's 15 March 2027 date is its stated intention as of 3 December 2026.
- Chrome's rule targets CA keys using ECDSA P-256. A P-256 leaf key is shown as an advisory, not as a 2027 failure.
- The TLS 1.2 P-384 fallback is a forced handshake offering only `secp384r1`; a server that fails it may still support P-384 under different cipher preferences.
- CNSA 1.0 is not scored: it is a cryptographic suite, not a browser trust rule, and the page only shows the relevant key sizes and curves.
- ACME readiness cannot be inferred from a TLS handshake, so it is listed as an operator action and is not scored.
- The headline counters use the primary hostname. Amazon's apex `amazon.com` still negotiates classical `X25519`; `www.amazon.com` and `aws.amazon.com` negotiate the hybrid group.
- Private PKI is not public WebPKI. AWS Private CA, Windows Server AD CS and Cloudflare origin authentication are real deployments, but they do not make a browser-trusted public certificate post-quantum.
- Microsoft's Trusted Root PQC pilot roots are ML-DSA-87, test-only, and explicitly **not publicly trusted or for production**.
- Roadmap dates and percentages such as Cloudflare's are self-reported and can slip. Curated facts are reviewed manually; the live numbers are automatic.
- Meta appears in Anthropic's copy of the statement but not OpenAI's. It is shown separately and excluded from the eight-signatory counters.
- The 20 promoters are a curated, representative list, not a census of every site that mentions post-quantum cryptography. Promoter results are excluded from the eight-signatory counters and the trend chart.

## Corrections

Open a GitHub issue with the hostname, the observed handshake, and a source. Live measurements can be reproduced with `npm run check`; curated facts should cite a primary source.

Code is MIT licensed. Quoted facts remain the property of their publishers.
