# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Entries are generated from
[Conventional Commits](https://www.conventionalcommits.org/) by release-please and reviewed by a human.

## [0.5.1](https://github.com/Panacota96/rv-certcheck/compare/v0.5.0...v0.5.1) (2026-12-30)


### Bug Fixes

* **certs:** follow RFC 3161 and RFC 5280 for revocation reasons ([#61](https://github.com/Panacota96/rv-certcheck/issues/61)) ([c8ca80e](https://github.com/Panacota96/rv-certcheck/commit/c8ca80e994bba0cd052ff851fead3bca3bcd7f49))

## [0.5.0](https://github.com/Panacota96/rv-certcheck/compare/v0.4.0...v0.5.0) (2026-12-29)


### Features

* **gui:** name serious findings and mark outdated results ([#50](https://github.com/Panacota96/rv-certcheck/issues/50)) ([bec9028](https://github.com/Panacota96/rv-certcheck/commit/bec902892c4196b4f1f97c4fd46f24c80d45daf0))


### Bug Fixes

* **certs:** tighten revocation and timestamp checks ([#60](https://github.com/Panacota96/rv-certcheck/issues/60)) ([301b8e7](https://github.com/Panacota96/rv-certcheck/commit/301b8e7fc99c4e382dcfc906d83e7aee55ba3803))
* check a case the same way in every tool ([#51](https://github.com/Panacota96/rv-certcheck/issues/51)) ([0806fba](https://github.com/Panacota96/rv-certcheck/commit/0806fba4174131fb7e6d11589c461b191d0e90e1))
* **gui:** end the audit log when the window closes during a run ([#47](https://github.com/Panacota96/rv-certcheck/issues/47)) ([069d558](https://github.com/Panacota96/rv-certcheck/commit/069d55864ba923965e37353c70d4eb6fa89595e7))
* keep the review log and registered paths on the named folder ([#58](https://github.com/Panacota96/rv-certcheck/issues/58)) ([52350ef](https://github.com/Panacota96/rv-certcheck/commit/52350ef2ca206407786a5eeb9f091c4710e859c4))

## [0.4.0](https://github.com/Panacota96/rv-certcheck/compare/v0.3.4...v0.4.0) (2026-12-23)


### Features

* **gui:** add in-app "How to use" help (R-045) ([#41](https://github.com/Panacota96/rv-certcheck/issues/41)) ([e84f9bf](https://github.com/Panacota96/rv-certcheck/commit/e84f9bfa7723ee46cb925a1f95b6351933fa03ef))


### Bug Fixes

* **gui:** keep every PIN and CA action with the key it was meant for ([#43](https://github.com/Panacota96/rv-certcheck/issues/43)) ([7191179](https://github.com/Panacota96/rv-certcheck/commit/71911793561daae8c65abf939c923ca8a4880d66))
* **gui:** never show a run under another case ([#46](https://github.com/Panacota96/rv-certcheck/issues/46)) ([5c0138a](https://github.com/Panacota96/rv-certcheck/commit/5c0138a9fc5e2a6fb534eecff3d822803253c164))
* **gui:** refuse drops during a run and report failed guide launches ([#45](https://github.com/Panacota96/rv-certcheck/issues/45)) ([42a29db](https://github.com/Panacota96/rv-certcheck/commit/42a29db16e53851dc5e8b295dc5f5ef54f2bc042))
* report failed log writes, stale checks, dead workers and skipped links ([#44](https://github.com/Panacota96/rv-certcheck/issues/44)) ([c6f2060](https://github.com/Panacota96/rv-certcheck/commit/c6f20605ccc902f860f77bb3bbe0b06fc37c71f8))

## [0.3.4](https://github.com/Panacota96/rv-certcheck/compare/v0.3.3...v0.3.4) (2026-12-15)


### Bug Fixes

* **core:** compare log paths case-insensitively on Windows (R-047) ([#38](https://github.com/Panacota96/rv-certcheck/issues/38)) ([a18339f](https://github.com/Panacota96/rv-certcheck/commit/a18339fb6fb4366aafc8dc4c06ceac264cf80859))
* **gui:** open links in the browser ([#36](https://github.com/Panacota96/rv-certcheck/issues/36)) ([5d4f3ed](https://github.com/Panacota96/rv-certcheck/commit/5d4f3ed4fcb25e2a6744f20fa0693370829d8472))

## [0.3.3](https://github.com/Panacota96/rv-certcheck/compare/v0.3.2...v0.3.3) (2026-12-08)


### Bug Fixes

* **deps:** bump serde_json to 1.0.157 for RUSTSEC-2026-0649/0650 (R-036) ([#34](https://github.com/Panacota96/rv-certcheck/issues/34)) ([1a3009e](https://github.com/Panacota96/rv-certcheck/commit/1a3009e5e09dc9bb223b4626abb143a765f13795))
* **deps:** bump yanked pin-project-lite 0.2.17 to 0.2.19 (R-034) ([#32](https://github.com/Panacota96/rv-certcheck/issues/32)) ([c54b12e](https://github.com/Panacota96/rv-certcheck/commit/c54b12e234b8f8308499a021e939110f1987b296))

## [0.3.2](https://github.com/Panacota96/rv-certcheck/compare/v0.3.1...v0.3.2) (2026-11-25)


### Bug Fixes

* **trust:** accept leap seconds only at 23:59:60; test imprint and nonce bounds ([#29](https://github.com/Panacota96/rv-certcheck/issues/29)) ([0d256d7](https://github.com/Panacota96/rv-certcheck/commit/0d256d787bdebdc789d9f618bd0cd711e9382091))
* **trust:** reject malformed timestamp times instead of panicking; require the nonce ([#26](https://github.com/Panacota96/rv-certcheck/issues/26)) ([ebd0f65](https://github.com/Panacota96/rv-certcheck/commit/ebd0f65d5ad35bdca3f25a192ce88be54d7b5d2b))

## [0.3.1](https://github.com/Panacota96/rv-certcheck/compare/v0.3.0...v0.3.1) (2026-11-24)


### Performance Improvements

* **verify:** stream the audit log instead of holding every entry ([#24](https://github.com/Panacota96/rv-certcheck/issues/24)) ([1014450](https://github.com/Panacota96/rv-certcheck/commit/1014450b9fdd06964850c093969cfc07d803b896))

## [0.3.0](https://github.com/Panacota96/rv-certcheck/compare/v0.2.4...v0.3.0) (2026-11-21)


### Features

* **update:** check for a newer release (update-check, start-up banner) ([#22](https://github.com/Panacota96/rv-certcheck/issues/22)) ([561ab28](https://github.com/Panacota96/rv-certcheck/commit/561ab283c47fa22f99b90f70703da322dacef77a))

## [0.2.4](https://github.com/Panacota96/rv-certcheck/compare/v0.2.3...v0.2.4) (2026-11-19)


### Bug Fixes

* **deps:** drop the unmaintained chrono dependency (RUSTSEC-2026-0543); every date written or read is golden-tested byte-identical ([1d90057](https://github.com/Panacota96/rv-certcheck/commit/1d900579ada8c8ad9696c94f57455351032507cc))

## [0.2.3](https://github.com/Panacota96/rv-certcheck/compare/v0.2.2...v0.2.3) (2026-11-14)


### Bug Fixes

* **core:** late audit entries and redirected run folders cannot hide an edited output ([fd1d481](https://github.com/Panacota96/rv-certcheck/commit/fd1d4815ccf3c3e2e6450e1de6c4e93693194f58))
* verify-log and verify-case re-hash the outputs the audit log records ([33ca633](https://github.com/Panacota96/rv-certcheck/commit/33ca633b6319cf80329f725055da58d0f4117676))
* **verify:** re-hash the outputs a run's audit log records ([a0c0043](https://github.com/Panacota96/rv-certcheck/commit/a0c004378e514261c4ea3377fd4d2c5578300b77))

## [0.2.2](https://github.com/Panacota96/rv-certcheck/compare/v0.2.1...v0.2.2) (2026-11-10)


### Bug Fixes

* **certs:** match the point at infinity exactly so Ed25519 keys starting 0x00 are accepted ([94b5443](https://github.com/Panacota96/rv-certcheck/commit/94b54436c8800c8a51e8eddcf703f637e7dc71a3))
* **security:** patch dependency advisories, blind RSA signing, check advisories in CI ([2756a2c](https://github.com/Panacota96/rv-certcheck/commit/2756a2cc8873e88dae299e7ad99f59d61da2028c))
* **security:** patch dependency advisories, blind RSA signing, check advisories in CI ([2b27e90](https://github.com/Panacota96/rv-certcheck/commit/2b27e9044fc6de25dd3cc260c6e0454d53c0d456))

## [0.2.1](https://github.com/Panacota96/rv-certcheck/compare/v0.2.0...v0.2.1) (2026-11-10)


### Bug Fixes

* **trust:** drive timestamp checks from the audit log; RFC 3161/5280 TSA path rules ([4005378](https://github.com/Panacota96/rv-certcheck/commit/4005378b682885fb62aadca2c389d9990e27685c))
* **trust:** verify the TSA CMS signature and, with --tsa-ca, its chain ([aa83f08](https://github.com/Panacota96/rv-certcheck/commit/aa83f0884256fd06278a11ed87e7ec0f776b637e))
* **trust:** verify the TSA CMS signature and, with --tsa-ca, its chain ([24e3949](https://github.com/Panacota96/rv-certcheck/commit/24e394915421a32408166a25db55ecc4973158f3))

## [0.2.0](https://github.com/Panacota96/rv-certcheck/compare/v0.1.0...v0.2.0) (2026-11-04)


### Features

* **certs:** freeze the certificate model, the certificate-layer API and the finding catalogue ([e82bf76](https://github.com/Panacota96/rv-certcheck/commit/e82bf763e62318ed4c66e2a5e76816dfd9ee36ae))
* **cli:** audited pki, csr, lab, keys and tokens commands ([5f55596](https://github.com/Panacota96/rv-certcheck/commit/5f555965e8bff727962f3655251e8b09626f6d85))
* **cli:** hidden describe --json (rakvor.describe/1) and GUI --case-dir for RV Hub ([acd0b35](https://github.com/Panacota96/rv-certcheck/commit/acd0b35307cc8ba0808a1d2065aed09c07baccc5))
* **core,cli:** --online revocation fetching enabled and audited; no ANALYSIS_NOT_IMPLEMENTED path ([bd660a8](https://github.com/Panacota96/rv-certcheck/commit/bd660a8bb80e2120344ae45cc53d658011712adc))
* **core:** creation module, the audited run of a creation operation for non-CLI front-ends (additive) ([aca83f8](https://github.com/Panacota96/rv-certcheck/commit/aca83f8e4775a72bf2e0368a728ea67e28f90d81))
* **create:** Rakvor PKI, CSRs, seeded lab sets and PKCS[#11](https://github.com/Panacota96/rv-certcheck/issues/11) tokens ([270c3ba](https://github.com/Panacota96/rv-certcheck/commit/270c3bad2a5b3212b0c729fcfbede5d84367430d))
* **gui:** Analyze, Create and Trust lists tabs over the certificate layer ([0ebb586](https://github.com/Panacota96/rv-certcheck/commit/0ebb58628e76fe80a98413b301f39a9f38630ea2))
* **gui:** Rakvor window and .exe icon, headless screenshots, GUI usage guide ([3a6b0cc](https://github.com/Panacota96/rv-certcheck/commit/3a6b0cc0d37dbd38f60da4efc64f1d12ff18341f))


### Bug Fixes

* **analysis:** trust-list status at the date, CERT_CHAIN_INVALID, honest wording, timestamp imprint pairing ([2f17f6b](https://github.com/Panacota96/rv-certcheck/commit/2f17f6bfdd8355179dead781daa30b11e3f1699d))
* **create:** DER length reader never panics on non-DER bytes (raw token EC points); drop unused rcgen; guide: rv-hashinv scan verb ([441003b](https://github.com/Panacota96/rv-certcheck/commit/441003bb938f7a1b9664558c84d06256fe3b95c2))
* **gui:** masked fields keep no undo history (egui's undoer copies the text) ([ed1ffcf](https://github.com/Panacota96/rv-certcheck/commit/ed1ffcfad589fddd369f60515c3fb18add56d72a))
* **pki:** record ca.json and check crl/latest.crl, pki set --crl-url, parent of imported CAs, RSA examiner keys ([34c2a87](https://github.com/Panacota96/rv-certcheck/commit/34c2a872476199142ec8658935985495c1f604d4))
* **tokens:** portable CK_ULONG conversion for RSA modulus bits (Windows build) ([a804c77](https://github.com/Panacota96/rv-certcheck/commit/a804c77278b544d0d8c6483f855321f5b292c0aa))

## [Unreleased]

### Fixed
- Timestamp verification (`verify-log`, `verify-case`) is driven by the audit log's `timestamp_obtained`
  entries: deleting a token's `timestamp-<SEQ>.json` no longer skips its signature and chain checks (with `--tsa-ca`
  an untrusted TSA passed that way). A recorded token whose `.tsr` or `.json` is missing, or whose metadata disagrees
  with the entry, is a problem (exit 3); a token file that nothing records is checked too, or is a problem when it
  cannot be.
- The TSA certificate's extended key usage must be critical and contain only `id-kp-timeStamping` (RFC 3161 §2.3),
  as in rv-certcheck.
- `--tsa-ca` path validation enforces `pathLenConstraint` (anchor included, self-issued certificates not counted),
  `keyCertSign` for issuers with keyUsage, directoryName name constraints, and rejects unsupported critical
  extensions on any certificate of the path (policy processing and other name forms are not implemented: such
  chains fail closed). Path building tries every candidate issuer and anchor (cross-signed intermediates, renewed
  anchors, self-issued key-rollover intermediates), at most 8 certificates deep, without loops. Tested against 34
  fixture chains cross-checked with `openssl verify -purpose timestampsign` (`tests/fixtures/tsa-chains`).
- Docs: the `openssl ts -verify` cross-check is labelled a signature/chain check; revocation of the TSA certificate
  is never checked by the tool and must be established from CRL/OCSP evidence covering genTime.
- `verify-log` and `verify-case` now verify the TSA's CMS signature on every RFC 3161 token (signer certificate
  in the token, ESS signing-certificate binding, message digest over TSTInfo, RSA PKCS#1 v1.5 signature,
  `timeStamping` key usage); before, a token with an altered signature was reported intact. `verify-log --tsa-ca
  <PEM>` also validates the TSA certificate chain at genTime; without it the output says "chain not checked".
  Unreadable bundle: exit 1; signature or chain failure: exit 3. Revocation is not checked; RSA signers only.

### Added
- Project scaffolded with rakvor-tool-forge (rust profile) on 2026-11-03.
- **Analysis** (`analyze`): recognition by content of certificates, PEM bundles, PKCS#7, PKCS#12 (password from
  `--p12-pass-env`, never logged), CRLs, OCSP responses, RFC 3161 tokens, private keys and CSRs; full field
  extraction and `certificate.txt` (OpenSSL dump).
- RFC 5280 path validation by vendored OpenSSL 3 with the OpenSSL code at every depth, every error collected by
  re-running the verifier, and `chain.json` per item; `--anchor FILE|rakvor|system|tl:eu@ID|tl:co@ID`,
  `--at now|DATE|RFC3339|signing-time`, `--purpose` (including the tool's own `document-signing` rule).
- Revocation from CRLs and OCSP responses supplied (`--crl`, `--ocsp`) or found among the evidence, with stated
  freshness rules; `--online` fetching of CDP and AIA OCSP URLs (HTTP/HTTPS, 15 s, 20 MiB, no cache), every
  fetch audited (`revocation_fetched`).
- RFC 3161 token verification: status, CMS signature, ESS signing-certificate(-v2), TSA chain at genTime.
- Weak-key (RSA < 2048, DSA, EC < 256) and weak-signature (MD2/MD4/MD5/SHA-1) findings; name-constraint
  findings naming the entry; private-key matching; `CERT_ISSUED_BY_RAKVOR_INTERNAL`.
- 27 finding codes and 9 limitations (plus the run note `AT_SIGNING_TIME_TOKENS_ONLY_V01`) worded in en/es/fr
  with *shows* and *does not prove*.
- `CERT_CHAIN_INVALID` (high): every OpenSSL verify error not mapped to a specific finding (13, 14, 24, 25, 32,
  34, 37, 79, …), with OpenSSL's code and reason; these were reported as `CERT_CHAIN_UNTRUSTED` before.
- Timestamp imprint pairing: a token is checked against the evidence file of the same stem in the run
  (`data.tsr` ↔ `data`, `data.*`); a mismatch is `TIMESTAMP_TOKEN_INVALID` ("imprint does not match <file>"); a
  token without such a file is valid with `imprint_checked=no` and is worded as not linked to any file.
- `describe --json` (hidden, `rakvor.describe/1`, `schemas/describe.schema.json`) and `rv-certcheck-gui --case-dir`
  for RV Hub.
- `pki set --crl-url URL`, `pki import --issuer-cert FILE` (parent certificate SHA-256; issuer subject and key id
  recorded for every imported intermediate), `pki issue --allow-non-rsa-examiner`.
- CI runs the PKCS#11 tests against a SoftHSM2 token on Linux.
- **Trust lists** (`trust-list import|list|show`, each an audited run): EU LOTL/TL (ETSI TS 119 612) and the
  curated Colombian CSV (`schemas/trustlist-co.schema.json`) as dated, hashed snapshots. A `tl:` anchor trusts
  only certificates of CA services (and, for timestamping, TSA services) whose status at `--at` is granted,
  recognised at national level or accredited, status history included; a chain ending in a withdrawn or
  suspended service is `CERT_CHAIN_UNTRUSTED` naming the service and its status.
- **Creation**: `pki init-root|import|issue|revoke|crl|ocsp-sign|show|verify` with CA folders (`rakvor.ca/1`),
  hash-chained `issued.jsonl`, profiles intermediate, code-signing, examiner (`.p12`), tsa, tls-server
  (`client-internal` refused until the CP/CPS exists), keys in PBES2-encrypted PKCS#8 or on PKCS#11 tokens
  (`--confirm-root` for a token root); `csr new|show`; `lab make` (seeded, byte-identical sets with
  `expected_findings.json`); `keys match`; `tokens list`. Every certificate carries the Rakvor internal-use policy.
- **CA folder integrity**: every `ca.json` the tool writes is recorded in `issued.jsonl` (`ca_json_written`, SHA-256)
  and `crl/latest.crl` must be the newest recorded CRL, so a hand edit (e.g. `crl_url`, `allowed_profiles`) fails
  `pki verify` and every operation (exit 3).
- `--key-type` is optional for `pki init-root` and `pki issue`: library defaults per profile (rsa-4096 root, p-384
  intermediate, p-256 tsa / tls-server, rsa-3072 code-signing / examiner), shown in the help and followed by the
  GUI. An EC or Ed25519 examiner key is refused unless `--allow-non-rsa-examiner` (rv-hashinv signs with RSA only).
- Independent oracles: OpenSSL CLI fixtures, Python `cryptography`, the seeded lab set, the sample's
  `expected_findings.json`; fuzz tests of the parsers.
- Documentation: README, theory (plain-language and expert parts), admissibility (Ley 527 arts. 28–30 and 35–37,
  eIDAS trust lists, ISO/IEC 27037/27041/27042, FRE 702, CPR Part 35; draft pending legal review), reports
  (finding catalogue), architecture, installation (Rakvor-root signature check, PKCS#11, vendored OpenSSL build),
  usage, case folder, forensic audit (creation runs, `issued.jsonl`), company PKI guide.

### Known limitations (v0.1)
- No validated error rates; verdicts are compared with OpenSSL and Python `cryptography` on synthetic sets only.
- EU trust-list signatures are not verified; the Colombian ONAC list is curated by hand.
- `--anchor system` is Unix-only (the Windows ROOT store is not read).
- `--at signing-time` gives a signing time only to timestamp tokens (their genTime); other items are judged now and
  the run says so (`AT_SIGNING_TIME_TOKENS_ONLY_V01`).
- A timestamp token with no evidence file of the same stem in the run is not linked to any file.
- CA folders created before the `ca.json` record existed are refused by `pki verify`; re-create or re-import them.
- Signed documents (PAdES, XAdES), S/MIME, Authenticode, OpenPGP, JWS and live TLS are planned for v0.2.
- Certificates issued by Rakvor are for internal use only: not a *firma digital* (Ley 527 art. 28), not qualified
  (eIDAS).
