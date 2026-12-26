# Quick guide

RV CertCheck examines certificates and other cryptographic evidence: X.509 certificates and PEM bundles, PKCS#7,
PKCS#12, CRLs, OCSP responses, RFC 3161 timestamp tokens, private keys and CSRs. It reads each piece of evidence you
give it (one file, a folder or a list of files) without changing it, hashes it, recognises it by its content, and
builds and checks every certificate chain with OpenSSL 3 at the instant (`--at`) and for the purpose (`--purpose`)
you choose, against the trust anchors you choose (`--anchor`), with the revocation data you supply. It writes reports
for the examiner and for the client, and records every action in a hash-chained audit log. Its findings are
**signals, not verdicts**: each one says what it shows and what it does not prove. A valid chain does not prove that
the holder signed a document or that the anchor deserves trust, and an invalid or untrusted chain does not prove that
a certificate is false. The same tool also creates Rakvor's internal certificates (internal use only), CSRs and
reproducible lab sets. This page covers the six common tasks. The full guide is [usage.md](usage.md), and every option
is in [usage-cli.md](usage-cli.md).

```mermaid
flowchart LR
    E[/"Certificates, CRLs, OCSP,<br/>tokens, keys, CSRs"/] --> A["1 · analyze --anchor --at"]
    E --> AC["2 · analyze --case-dir"]
    A --> O[("rakvor-out/<br/>logs + reports + chain.json")]
    AC --> C[("Case folder<br/>registry + case log + runs")]
    O --> VL["3 · verify-log"]
    C --> VC["4 · verify-case"]
    O -. "offline run" .-> TS["5 · timestamp"]
    TS --> VL
    L["6 · lab make"] --> LS[("lab set +<br/>expected_findings.json")]
    LS --> A
```

## Two ways to use it

| Mode | Program | When to use it |
| --- | --- | --- |
| Desktop app (GUI) | `rv-certcheck-gui.exe` (Start menu: *RV CertCheck*) | Windows 10/11. Three tabs: **Analyze** (pick the evidence and the checks, press **Start review**, then read each chain), **Create** (the internal PKI, CSRs, lab sets) and **Trust lists**. |
| Command line (CLI) | `rv-certcheck.exe` | Scripts, batches, the verification commands (`verify-log`, `verify-case`, `timestamp`) and every creation command (`pki`, `csr`, `lab`, `keys`, `tokens`, `trust-list`). |

Both use the same engine. With the same evidence and options they give the same hashes and findings, and both write
the same files.

## Desktop app: what each button does

Nothing is written to disk until a run or an operation starts. Each change you make before that is kept in memory,
then written to that run's audit log as a `ui_*` entry. Passwords and PINs are typed into masked fields only and are
never written anywhere.

| Button or box | What it does | What it writes |
| --- | --- | --- |
| **Add files…** (Analyze) | Opens the Windows file picker and adds the chosen files to the evidence list. | `ui_input_added` (one per file) |
| **Add folder…** (Analyze) | Adds a whole folder. | `ui_input_added` |
| **Add path** | Adds the path typed in the box next to it (pressing Enter does the same): evidence, an anchor file, a CRL or an OCSP response, depending on the row. | `ui_input_added`, `ui_anchor_changed`, `ui_revocation_file_added` |
| Drag and drop | Files or folders dropped onto the window are added to the evidence list, as with **Add files…**. | `ui_input_added` |
| **x** (next to an entry) | Removes that entry (evidence, anchor, trust-list anchor, CRL or OCSP file). | `ui_input_removed`, `ui_anchor_changed`, `ui_revocation_file_removed` |
| **Include subfolders** | On by default: the folders are read with their subfolders. | `ui_recursive_changed` |
| **Browse…** next to **Case folder** | Chooses the shared case folder. Without `case.json`, a case ID is required. Starting the run creates a case there. The output folder then becomes `<case>/runs/rv-certcheck/<RUN-ID>` and you can no longer edit it. | `ui_case_dir_changed` |
| **Rakvor root (bundled)** and **System store** (Trust anchors) | Trust the bundled Rakvor internal root, or the operating system's store (not read on Windows in v0.1). With no anchor at all, every chain is reported untrusted. | `ui_anchor_changed` |
| **Browse…** next to an anchor, CRL or OCSP row | Picks a root certificate file (PEM, DER, PKCS#7), a CRL or an OCSP response. The *Add a trust-list snapshot…* selector adds an imported snapshot as an anchor. | `ui_anchor_changed`, `ui_revocation_file_added` |
| **Judge at** and **Purpose** (selectors) | The instant the chains are judged at (now, a date, or the signing time) and the purpose checked against key usage and EKU. | `ui_at_changed`, `ui_purpose_changed` |
| **Fetch CRLs and OCSP from the certificates' URLs** | Off by default. Fetches revocation data online; every URL, time and response SHA-256 goes to the audit log and `chain.json`. | `ui_online_revocation_changed` |
| **Browse…** next to **Output folder** | Chooses where `logs/` and `reports/` are written (default `rakvor-out`). | Nothing until the run: the folder used is recorded in `environment.json` |
| **Examiner** and **Case ID** (text fields) | The examiner's name (default: your Windows user) and a case ID, required for new cases. | Nothing until the run: the examiner is written in every audit entry and report, the case ID on the reports |
| **Trusted timestamp**: **Request it (sends only a hash to the server below)** (tick box) and **TSA address** | On by default. Asks the RFC 3161 authority at that address to timestamp the audit log. | `ui_timestamp_changed` |
| **Browse…** next to **Signing certificate (.p12/.pfx)** | Chooses your certificate. Each PDF report is then signed with it. Type the **Certificate password** in the field below it. The password is kept in memory only and is never logged. | `ui_signing_certificate_changed` (the path only) |
| **Start review** | Starts the run with the settings shown. | `ui_start_clicked`, then the whole run (see [Where the outputs go](#where-the-outputs-go)) |
| **Cancel** | Stops after the current chunk and writes partial reports. | `item_cancelled`, `run_cancelled` |
| **Open report** | Opens the statistics report of the finished run (or the report of a Create operation). | Nothing |
| **Open log folder** | Opens the run's log folder. | Nothing |
| A row of the Results table | Opens the chain view of that item: each chain from the leaf to its anchor, OpenSSL's code and reason at every depth, revocation, parsed fields and `certificate.txt`. | `ui_item_selected` |
| **Browse…** next to **CA folder**, **Open (pki show)**, **Verify (pki verify)** (Create) | Opens a CA folder (its certificates and their revocation state) or checks its `issued.jsonl` hash chain and recorded files. | `ui_ca_folder_opened`, then the audited `pki show` / `pki verify` run |
| **Browse…** next to **Runs folder (audit logs and reports)** (Create) | Where each Create operation writes its audit log and report. | Nothing until an operation runs |
| **List tokens** (Create) | Lists the tokens a PKCS#11 module sees (no PIN needed); their serials then appear in every token key choice. | `ui_token_selected` when one is chosen, then the audited `tokens list` run |
| **I confirm: create the ROOT key on this token (--confirm-root)** | Required by the New root wizard to create a root key on a token. | `ui_confirm_root_changed` |
| **From a CSR** (tick box, Issue wizard) | Certifies the key of a CSR instead of making a new key. | Part of the operation's parameters |
| **Run** (Create) | Runs the chosen wizard (New root, Import existing CA, Issue, Revoke, CRL, CSR, Lab set) in the background. | `ui_wizard_submitted`, `ui_operation_started`, then the audited `pki`, `csr` or `lab` run |
| **Open folder** (Create result) | Opens the folder the operation wrote to. | Nothing |
| **Refresh** and **Browse…** next to **Snapshot folder** (Trust lists) | Re-reads the snapshot folder, or picks the XML or CSV file to import. | Nothing |
| **Import** (Trust lists) | Imports the chosen EU XML or Colombian CSV as a dated, hashed snapshot. | `ui_trust_list_kind_changed`, then the audited `trust-list import` run |
| **anchor** (tick box on a snapshot) | Uses that snapshot as a trust anchor in the Analyze tab (`tl:<list>@<id>`). | `ui_anchor_changed`; inspecting a snapshot writes `ui_trust_list_inspected` |
| **Evidence IDs** (result panel) | After a run in a case folder, lists each item's evidence id (E0001…) and its registry check. Read-only. | Nothing |
| **Warnings** (result panel) | Lists the errors met during the run. Read-only. | Nothing here: the run logs each error as `item_error` |

The timestamp is eIDAS-qualified only if the TSA address is that of a qualified trust service provider (QTSP) on an EU
trusted list; the default address (DigiCert) is not one. Certificates created by the Create tab are for Rakvor's
internal use only: they are not a *firma digital* (Ley 527 de 1999 art. 28) and not qualified certificates (eIDAS).

The selectors (hash algorithms, report language, interface language, custody form, tab) are recorded too:
`ui_hash_selection_changed`, `ui_language_changed`, `ui_interface_language_changed`, `ui_jurisdiction_changed` and
`ui_tab_changed`; in the Create tab, `ui_wizard_opened`, `ui_profile_changed` and `ui_key_mode_changed`.

## Task 1: Analyse certificate evidence

1. Check the build once on this PC: `rv-certcheck self-test` must print `PASS` for every algorithm (exit code 0).
2. Choose what you trust and when: obtain each root from its CA's official repository (or an EU trusted list) and
   pass it with `--anchor`; pass the signing date with `--at`. Nothing is trusted unless you say so.
3. Run the analysis on a verified copy of the evidence. Leave out `--no-timestamp` when the PC can reach the TSA: the
   run then also obtains the timestamp (`timestamp: ok …`).

   ```powershell
   rv-certcheck analyze -i evidence --anchor anchors\rakvor-lab-root.crt --at 2026-06-01 --hash sha256,md5 --lang es --case CASE-2026-014 --actor "Ana Ruiz" --no-timestamp
   ```

4. Read the summary. On a copy of the lab sample (`examples\sample\evidence` in `evidence`, `examples\sample\anchors`
   in `anchors`, 13 files), offline (`--no-timestamp`), the command above prints:

   ```text
   DONE (high-severity findings)  run 20261126T141703Z-8228fd
     items: 13  bytes: 18185  errors: 0  elapsed: 0.3 s
     findings: high 4, medium 4, low 0, info 9
     timestamp: off
     report: rakvor-out\reports\20261126T141703Z-8228fd\statistics.es.html
     logs:   rakvor-out\logs\20261126T141703Z-8228fd
   ```

5. Open the `report:` file. Then, for each item, open `technical.<LANG>.html` (for the examiner) or
   `summary.<LANG>.html` (for the client), and `chain.json`: read `at` and `anchors` first, then `status`, every
   error with its depth, and each node's revocation.

**What it writes:** `rakvor-out/logs/<RUN-ID>/` (audit log, `hashes.csv`, `environment.json`) and
`rakvor-out/reports/<RUN-ID>/` (statistics report, and per item `chain.json`, `certificate.txt`, a technical review,
a summary and a custody form).

**How to read the result:** `DONE` with exit code 0 means no high-severity finding. `DONE (high-severity findings)`
with exit code 3 is a normal outcome for evidence, not an error: the sample holds an expired, a revoked and a
wrong-root certificate and a key that does not match. Each finding states what it shows and what it does not prove;
[usage.md](usage.md#4-interpreting-each-finding) says what to check next for each code. Offline, revocation is only as
complete as the CRLs and OCSP responses supplied: `REVOCATION_UNKNOWN` means it was not established.

Analysis options:

| Option | What it sets |
| --- | --- |
| `--input` (`-i`) | A file or folder to review. Repeat it for several. |
| `--input-list` (`-L`) | A text file with one path per line. |
| `--recursive` (`-r`) | Also read subfolders. |
| `--hash` (`-H`) | One or two of md5, sha1, sha256, sha512, sha3-256, blake3 (default sha256). |
| `--out` (`-o`) | Output folder (default `rakvor-out`). A folder inside an evidence folder is refused before anything is written. |
| `--lang` (`-l`) | Report language: en, es, fr or all. |
| `--actor` (`-a`) | Examiner name in the audit log and the reports. |
| `--case` (`-c`) | Case identifier printed on the reports. |
| `--progress` (`-p`) | bar, jsonl (one JSON event per line) or none. |
| `--jurisdiction` (`-j`) | Custody form: co (Colombia) or fr (France). |
| `--tsa-url` | RFC 3161 authority (default `http://timestamp.digicert.com`). |
| `--no-timestamp` | No timestamp request (offline labs). |
| `--sign-cert` | Your `.p12`/`.pfx` certificate: each PDF report is signed with it. |
| `--sign-pass-env` | The environment variable that holds its password (default `RV_SIGN_PASSWORD`). |
| `--anchor` | What is trusted: a root file, `rakvor`, `system`, or a trust-list snapshot `tl:eu@latest`. Repeat it for several. |
| `--at` | The instant the chains are judged at: now (default), a date, an RFC 3339 time, or signing-time. |
| `--purpose` | any (default), tls-server, tls-client, code-signing, document-signing, email or timestamping. |
| `--crl` | A CRL file used for revocation. Repeat it for several. |
| `--ocsp` | An OCSP response file used for revocation. Repeat it for several. |
| `--online` | Fetch CRLs and OCSP responses from the certificates' URLs (every URL audited); off by default. |
| `--p12-pass-env` | The environment variable that holds the password of PKCS#12 items (default `RV_P12_PASSWORD`). |
| `--case-dir` | The shared case folder (Task 2). |
| `--evidence` (`-E`) | Registered evidence ids to examine again (Task 2). |

## Task 2: Analyse evidence in a case folder

1. Choose one folder for the case, on the case volume, for example `cases\CASE-2026-014`. rv-certcheck is an analysis
   tool: it verifies each file against the evidence registry that the intake tool, rv-hashinv, writes. It never writes
   the registry itself.
2. Register the evidence with rv-hashinv (it creates the case, so give `--case` and `--jurisdiction`):

   ```powershell
   rv-hashinv scan --case-dir cases\CASE-2026-014 --case CASE-2026-014 --jurisdiction co -i evidence --no-timestamp --progress none
   ```

3. Analyse every registered item:

   ```powershell
   rv-certcheck analyze --case-dir cases\CASE-2026-014 --anchor anchors\rakvor-lab-root.crt --at 2026-06-01 --no-timestamp
   ```

4. Read the last line of the summary:

   ```text
     case:   CASE-2026-014 (analysis) registered 0 (new 0), verified 13, mismatched 0, not in registry 0
   ```

5. Later, to examine some registered items again (here the expired and the mismatched certificates), give their ids:

   ```powershell
   rv-certcheck analyze --case-dir cases\CASE-2026-014 --evidence E0005,E0006 --anchor anchors\rakvor-lab-root.crt --at 2026-06-01 --no-timestamp
   ```

**What it writes:** the run under `runs/rv-certcheck/<RUN-ID>/logs` and `/reports`, and its `run_started` and
`run_finished` entries in `case-log.jsonl` (the intake writes `case.json`, the registry `evidence/registry.json` and
`.csv` and its own run under `runs/rv-hashinv/`).

**How to read the result:** `verified` counts the files whose hashes match the registry. A file that differs from the
registry gets the high finding `EVIDENCE_HASH_MISMATCH_WITH_CASE` (it is still analysed); a file not in the registry
gets `EVIDENCE_NOT_IN_CASE_REGISTRY` (medium). Exit code 3 before anything is read means that the case folder failed
verification: nothing was written to it (run Task 4). Exit code 2 means a usage error, for example a folder that
belongs to another case or an unknown evidence id.

## Task 3: Verify a run's audit log

1. Point `verify-log` at the run's log folder (or at the `audit.jsonl` in it):

   ```powershell
   rv-certcheck verify-log rakvor-out\logs\20261126T141703Z-8228fd
   ```

2. Read the output:

   ```text
   OK  92 entries, chain intact: rakvor-out\logs\20261126T141703Z-8228fd\audit.jsonl
       truncation not detectable without a timestamp or case record
       outputs: 169 verified of 169 recorded (md5, sha256)
   ```

3. If the run has a timestamp, add `--tsa-ca <TSA roots.pem>` to also check the TSA certificate chain against the
   TSA's own root certificates.

**What it writes:** nothing. It only reads.

**How to read the result:** `OK` (exit code 0) means that no entry was edited, deleted or re-ordered, that each
timestamp token matches, and that each report, `chain.json`, `hashes.csv` and `environment.json` still has the digest
the log recorded. The `truncation` line says what proves the log is complete: with neither a timestamp nor a case
record, removed final entries cannot be detected. `BROKEN` (exit code 3) lists one problem per line. Exit code 1 means
that the log or the `--tsa-ca` file cannot be read. Revocation of the TSA certificate is never checked.

## Task 4: Verify a whole case

1. Run `verify-case` on the folder that holds `case.json`, with `--rehash` to read every registered file again:

   ```powershell
   rv-certcheck verify-case cases\CASE-2026-014 --rehash
   ```

2. Read the output (after Task 2: the rv-hashinv intake run and the two rv-certcheck runs):

   ```text
   OK  case CASE-2026-014: 8 case-log entries, 13 registered items, 3 runs verified: cases\CASE-2026-014
       outputs: 348 verified of 348 recorded by the runs' audit logs
       re-hashed 13 of 13 registered items: 13 match the registry
       final case-log entry: #8 9f2c…
       note: a case whose logs were all rewritten, or cut at the end with their run folders, cannot be told from an original: compare the final hash with a copy kept elsewhere
   ```

**What it writes:** nothing. It only reads.

**How to read the result:** `OK` (exit code 0) means that the case log, the registry, every run's audit log (of
every Rakvor tool) and the runs' recorded outputs are intact. Warnings (for example a run still in progress, or a
registered file not reachable for `--rehash`) are printed but do not fail the check. A file that differs from the
registry is a problem. A run folder that the case log does not announce, or a finished run whose end
is missing there, is a problem too. Items registered on a network path are named, not opened, unless you add
`--allow-network-paths`: whoever made the case wrote that path. Add
`--tsa-ca <CA bundle>` to check who issued the timestamps too; without it, that is a warning. `BROKEN` (exit code 3) lists each failed check. Exit code 1 means that the folder is not a case
folder (no `case.json`).

## Task 5: Add the timestamp after offline work

1. Offline, run the analysis as usual, or with `--no-timestamp` (or `RV_NO_TIMESTAMP=1`) so that no request is sent.
   Without `--no-timestamp`, the summary shows `timestamp: pending`.

   ```powershell
   rv-certcheck analyze -i evidence\leaf.crt -i evidence\intermediate.crt --anchor anchors\rakvor-lab-root.crt -o offline --no-timestamp
   ```

2. Once the network is back, timestamp the run's log folder:

   ```powershell
   rv-certcheck timestamp offline\logs\20261126T141705Z-40f951
   ```

3. Read the result: `OK  timestamp 2026-11-26T14:17:06Z by http://timestamp.digicert.com covers entry #21`. Use
   `--tsa-url` to choose another authority, and `--actor` to name the examiner in the new audit entry.
4. Run Task 3 on the same folder. It now shows the timestamp line, `TSA signature valid` and what the timestamp
   anchors:

   ```text
   OK  22 entries, chain intact: offline\logs\20261126T141705Z-40f951\audit.jsonl
       timestamp 2026-11-26T14:17:06Z by http://timestamp.digicert.com covers entry #21: TSA signature valid (signer: CN=DigiCert SHA256 RSA4096 Timestamp Responder 2026 1,O=DigiCert\, Inc.,C=US); chain not checked (pass --tsa-ca <CA bundle> to validate it)
       truncation not excluded: the timestamp's authority was not checked against a trusted list (use --tsa-ca)
       outputs: 31 verified of 32 recorded (sha256), 1 skipped
       not re-hashed: logs/timestamp-00021.tsr (RFC 3161 token: checked by the timestamp verification)
   ```

**What it writes:** `timestamp-<SEQ>.tsr` (the RFC 3161 token) and `timestamp-<SEQ>.json` in the log folder, and
the `timestamp_obtained` entry in `audit.jsonl`.

**How to read the result:** exit code 0 means that the timestamp was obtained and logged. Exit code 1 means that the
authority could not be reached; nothing changed, so try again later. Exit code 3 means that the log is missing or
broken; no timestamp is added to a log whose chain is broken. The timestamp proves when the log existed, not that the evidence is
authentic.

## Task 6: Make a lab set and check it

1. Write a reproducible lab set (same seed, set and base time give a byte-identical set). Lab keys are public: never
   use them for anything real.

   ```powershell
   rv-certcheck lab make --set full --seed 1 --lab-out lab-full-1
   ```

2. Read the result (first lines; one line per case follows, with the `openssl verify` code and the finding the case
   expects):

   ```text
   Lab set 'full' (seed 1, base time 2026-01-01T00:00:00Z) written: 13 cases, 22 files.
     folder:      lab-full-1
     valid-chain                openssl verify  0  expects CERT_CHAIN_VALID
   ```

3. Analyse one case with the files, anchor, CRL and instant that `lab-full-1\expected_findings.json` lists for it:

   ```powershell
   rv-certcheck analyze -i lab-full-1\revoked-by-crl\leaf.crt -i lab-full-1\ca\intermediate.crt --anchor lab-full-1\ca\root.crt --crl lab-full-1\ca\intermediate.crl --at 2026-01-01T00:00:00Z --no-timestamp
   ```

4. Check that the technical report lists the expected code (`CERT_REVOKED` here, with `CERT_ISSUED_BY_RAKVOR_INTERNAL`:
   lab certificates carry the Rakvor lab policy). The summary is `findings: high 1, medium 1, low 0, info 6`.

Lab options: `--set` (full or minimal), `--seed` (default 1), `--base-time` (default `2026-01-01T00:00:00Z`, never the
wall clock), `--lab-out` (an empty or missing folder), and the options of every creation command: `--out` (where the
run's audit log and report go, default `rakvor-out`), `--json` (print the result as JSON) and `--actor`.

**What it writes:** the lab set under `--lab-out` (`ca/`, one folder per case, `expected_findings.json`) and an
audited run under `--out` (`logs/<RUN-ID>/` and `reports/<RUN-ID>/report.json` and `.txt`).

**How to read the result:** exit code 0 means that the set was written. Exit code 3 means a refusal (for example a
`--lab-out` folder that is not empty: nothing is overwritten). A lab set is training and test material: its results
say how the tool behaves on known cases, not anything about real evidence.

## Other commands

| Command | What it does |
| --- | --- |
| `rv-certcheck self-test` | Checks every hash algorithm against published test values. |
| `rv-certcheck pki` | Rakvor's internal PKI ([company-pki.md](company-pki.md)): `rv-certcheck pki init-root`, `rv-certcheck pki import`, `rv-certcheck pki issue`, `rv-certcheck pki revoke`, `rv-certcheck pki crl`, `rv-certcheck pki ocsp-sign`, `rv-certcheck pki show`, `rv-certcheck pki set`, `rv-certcheck pki verify`. Internal use only. |
| `rv-certcheck csr` | `rv-certcheck csr new` creates a key and a CSR for a public or qualified CA; `rv-certcheck csr show` displays a CSR and checks its self-signature. |
| `rv-certcheck lab` | `rv-certcheck lab make` (Task 6). |
| `rv-certcheck keys` | `rv-certcheck keys match KEY CERT`: does this private key belong to this certificate (exit 0 yes, 3 no)? |
| `rv-certcheck tokens` | `rv-certcheck tokens list --pkcs11-module LIB`: the PKCS#11 tokens and keys on this machine. |
| `rv-certcheck trust-list` | `rv-certcheck trust-list import`, `rv-certcheck trust-list list`, `rv-certcheck trust-list show`: dated, hashed snapshots of the EU and Colombian trust lists, for `--anchor tl:eu@latest`. |
| `rv-certcheck update-check` | Tells you whether a newer release is published. It only notifies: nothing is downloaded. `RV_NO_UPDATE_CHECK=1` turns it off. |
| `rv-certcheck describe --json` | Prints the tool's description for RV Hub. It reads and writes nothing. |

## Exit codes

| Code | Meaning | Returned by |
| --- | --- | --- |
| 0 | Completed; no high-severity finding (verification commands: everything checked is intact; creation commands: done). | every command |
| 1 | Runtime error: input not found, output not writable, case log locked, wrong password or PIN, token or crypto failure, TSA unreachable (`timestamp` only; `analyze` shows `timestamp: pending` and goes on), not a case folder, a failed self-test, or an update check that could not be made. | `analyze`, `verify-log`, `verify-case`, `timestamp`, `self-test`, `pki`, `csr`, `lab`, `keys`, `tokens`, `trust-list`, `update-check` |
| 2 | Usage error: unknown option, bad value (`--anchor`, `--at`, `--purpose`), more than two algorithms, case folder of another case, unknown evidence id, empty subject, unknown profile or reason. | every command (unknown option); `analyze`, creation commands |
| 3 | At least one high-severity finding, a broken or truncated log, a failed case check, a creation refused by a safety rule or a CA folder that does not verify, a key that does not match (`keys match`), or (for `update-check`) a newer release. | `analyze`, `verify-log`, `verify-case`, `timestamp`, `pki`, `csr`, `lab`, `keys`, `tokens`, `trust-list`, `update-check` |
| 130 | Cancelled with Ctrl+C: partial reports are written and the cancellation is in the audit log. | `analyze` |

## Where the outputs go

```mermaid
flowchart TB
    OUT["--out (default rakvor-out)"] --> L["logs/&lt;RUN-ID&gt;/<br/>audit.jsonl · audit.log · hashes.csv<br/>environment.json · timestamp-SEQ.tsr/.json"]
    OUT --> R["reports/&lt;RUN-ID&gt;/<br/>statistics.json/.LANG.html/.LANG.pdf<br/>report.json/.txt (creation commands)"]
    R --> I["items/NNNNN-name/<br/>chain.json · certificate.txt<br/>technical · summary · custody"]
    CASE["--case-dir CASE"] --> CJ["case-log.jsonl<br/>(case.json, registry: rv-hashinv)"]
    CASE --> RUN["runs/rv-certcheck/&lt;RUN-ID&gt;/<br/>logs/ + reports/"]
    CR["pki · csr · lab"] --> CA[("--ca folder (issued.jsonl), --key-file,<br/>--csr-out, --lab-out")]
```

Without `--case-dir`, each run creates `logs/<RUN-ID>/` and `reports/<RUN-ID>/` under `--out` (default
`.\rakvor-out`, relative to the current folder). With `--case-dir`, they go to `<CASE>/runs/rv-certcheck/<RUN-ID>/`.
CA folders, key files, CSRs and lab sets go where you name them. Trust-list snapshots go to
`%LOCALAPPDATA%\Rakvor\rv-certcheck\trust-lists\` (`RV_CERTCHECK_DATA` overrides it). Keep the log folder with the
reports: it is the proof of what was done.

## In-app help

**How to use** / **Open the guide** / **Close**

<!-- help:begin (generated from i18n help data: do not edit by hand) -->

### Analyze

Inspect certificates, chains and related files at a selected time and for a selected use. The checks report signals under the chosen settings and do not establish the authenticity or integrity of content.

1. Add files or folders, or choose an existing shared case folder.
2. Choose your trust anchors, check time, purpose and revocation sources. With no anchors, chains cannot be trusted to a selected root. On Windows with v0.1, leave System store off. Export the root and add it as a file anchor.
3. Choose evidence hashes and report settings. Review the timestamp and signing options, then start the review.
4. Select an item and a certificate in its chain to inspect the details. Open the report or log folder from the completed run.

| Field (as shown) | What it means | Required? | What to enter | Invalid when |
| --- | --- | --- | --- | --- |
| **Interface language** | Changes the interface and help language. | Optional (default: English) | English, Español or Français. | - |
| **Add files…** | Adds one or more files to the evidence list. | Button | On Windows, select files in the dialog. | - |
| **Add folder…** | Adds a folder to the evidence list. | Button | On Windows, select a folder in the dialog. | - |
| **…or type / paste a path and press Enter** | Enter a path to add evidence. A run needs at least one path or a case folder. | Optional (default: Empty) | Type a file or folder path, then press Enter or Add path. You can also drop files or folders onto the window. | - |
| **Add path** | Adds the typed evidence path to the list. | Button | Click after entering a file or folder path. | - |
| **x** | Removes one path from the evidence list and leaves the original in place. | Button | Click x beside the path. | - |
| **Include subfolders** | Includes nested folders when scanning a folder. | Optional (default: On) | Check or clear the box. | - |
| **Case folder** | Links the run to a shared case and fixes the output location. With no explicit paths, the run uses registered evidence. | Optional (default: Empty for a standalone launch) | Type or select a case folder. RV Hub can prefill it. | Check the path. Without case.json, you must supply an ID to create a case there. |
| **Browse…** | Links the run to a shared case and fixes the output location. With no explicit paths, the run uses registered evidence. | Button | Choose in the Windows dialog. | Check the path. Without case.json, you must supply an ID to create a case there. |
| **Rakvor root (bundled)** | Adds the bundled Rakvor root as a trust anchor. | Optional (default: Off) | Check to use this root for chain validation. | - |
| **System store** | Reads system roots on platforms other than Windows. | Optional (default: Off) | On Windows with v0.1, leave this off. Export the root and add it as a file anchor. | On Windows, v0.1 does not read the system store. Selecting it leaves the run without anchors. Results show ANALYSIS_STEP_FAILED for parsed items. |
| **…or a root certificate file (PEM, DER, PKCS#7)** | Adds a certificate file as a source of trust anchors. | Optional (default: No files) | Enter an existing PEM, DER or PKCS#7 certificate file, then press Enter or Add path, or use Browse. | - |
| **Add path** | Adds a certificate file as a source of trust anchors. | Button | Add the typed path. | - |
| **Browse…** | Adds a certificate file as a source of trust anchors. | Button | Choose in the Windows dialog. | - |
| **x** | Removes a certificate file from the selected anchor sources. | Button | Click x beside the file. | - |
| **x** | Removes a trust-list snapshot from the selected anchor sources. | Button | Click x beside the snapshot. | - |
| **Add a trust-list snapshot…** | Adds a stored trust-list snapshot as an anchor source. | Optional (default: No snapshots selected) | Choose a snapshot from the list once at least one is available. | - |
| **now** | Checks chains at analysis time. | Optional (default: Now) | Select now. | - |
| **date** | Checks chains at the time entered in the date field. | Optional (default: Now) | Select date. | - |
| **signing time** | Uses the timestamp token's generation time for its signer chain when supplied. Ordinary certificates have no signing time here and use analysis time. | Optional (default: Now) | Select signing time. | - |
| **2026-06-01** | Sets the reference date or time when Date is selected. | Required | Enter YYYY-MM-DD (midnight UTC) or RFC 3339, e.g. 2026-06-01T12:00:00Z. | Required in Date mode. Empty or unrecognized values are rejected. The parser also accepts now and signing-time. |
| **Purpose** | Chooses the intended certificate use to check. | Optional (default: any) | Choose any, tls-server, tls-client, code-signing, document-signing, email or timestamping. | - |
| **CRL files** | Adds local certificate revocation lists alongside the evidence. | Optional (default: No extra CRLs) | Enter an existing CRL path and press Enter or Add path, or use Browse. | - |
| **Add path** | Adds local certificate revocation lists alongside the evidence. | Button | Add the typed path. | - |
| **Browse…** | Adds local certificate revocation lists alongside the evidence. | Button | Choose in the Windows dialog. | - |
| **x** | Removes an extra CRL from the list. | Button | Click x beside its path. | - |
| **OCSP responses** | Adds local OCSP responses alongside the evidence. | Optional (default: No extra responses) | Enter an existing OCSP response path and press Enter or Add path, or use Browse. | - |
| **Add path** | Adds local OCSP responses alongside the evidence. | Button | Add the typed path. | - |
| **Browse…** | Adds local OCSP responses alongside the evidence. | Button | Choose in the Windows dialog. | - |
| **x** | Removes an extra OCSP response from the list. | Button | Click x beside its path. | - |
| **Fetch CRLs and OCSP from the certificates' URLs** | Allows network requests for CRLs and OCSP using certificate URLs. | Optional (default: Off) | Check the box to permit fetches. The audit log and chain.json record fetch details. | - |
| **PKCS#12 password** | Unlocks password-protected PKCS#12 items and supported encrypted keys. | Optional (default: Empty) | Type the password in the masked field when the input needs it. | - |
| **3. Hash algorithms (choose 1 or 2)** | Selects the algorithms used to record the evidence file digests. | Required | Keep one or two algorithms checked. The last selected algorithm cannot be cleared. | Initially SHA-256. If none of your choices match the case registry, the run adds a registry algorithm or replaces your second choice with one. |
| **md5** | Include this digest for evidence files. | Optional (default: Off) | Keep one or two algorithms checked. The last selected algorithm cannot be cleared. | - |
| **sha1** | Include this digest for evidence files. | Optional (default: Off) | Keep one or two algorithms checked. The last selected algorithm cannot be cleared. | - |
| **sha256** | Include this digest for evidence files. | Optional (default: On) | Keep one or two algorithms checked. The last selected algorithm cannot be cleared. | - |
| **sha512** | Include this digest for evidence files. | Optional (default: Off) | Keep one or two algorithms checked. The last selected algorithm cannot be cleared. | - |
| **sha3-256** | Include this digest for evidence files. | Optional (default: Off) | Keep one or two algorithms checked. The last selected algorithm cannot be cleared. | - |
| **blake3** | Include this digest for evidence files. | Optional (default: Off) | Keep one or two algorithms checked. The last selected algorithm cannot be cleared. | - |
| **Report language** | Sets the language of the reports separately from the interface. | Optional (default: The interface language) | Choose English, Spanish, French or all three. | - |
| **Output folder** | Sets the parent folder for standalone logs and reports. The case folder determines the path in case mode. | Required | Enter or browse to a writable folder. Initially rakvor-out. | Without a case, an empty path disables Start. A folder inside an evidence folder is refused before anything is written. With a case folder, this field is locked. |
| **Browse…** | Sets the parent folder for standalone logs and reports. The case folder determines the path in case mode. | Button | Choose in the Windows dialog. | - |
| **Examiner** | Identifies the examiner in reports and the audit log. | Optional (default: The operating system username) | Enter a name or identifier. | - |
| **Case ID** | Adds a case identifier to the run. | Optional (default: Empty. An existing case supplies its ID) | For an existing case, leave the ID blank or enter its exact ID. | If the folder lacks case.json, you must enter an ID. Starting the run then creates a case there. |
| **Custody form** | Selects the custody form for standalone runs and new cases. Existing cases use their stored jurisdiction. | Optional (default: Colombia) | Choose Colombia or France. | - |
| **Trusted timestamp** | Contacts the server at the TSA address; only a hash is sent. Requests an RFC 3161 timestamp for the audit chain head. This setting can make a network request independently of online revocation. | Optional (default: On) | Clear the checkbox to skip the request. | - |
| **TSA address** | Sets the timestamp authority endpoint while timestamping is enabled. | Optional (default: http://timestamp.digicert.com) | Enter the HTTP or HTTPS address of a timestamping authority. While timestamping is ticked, an empty address disables Start. A failed request is recorded as pending. | - |
| **Signing certificate (.p12/.pfx)** | PDF signing requires a PKCS#12 file with a certificate and an RSA private key. | Optional (default: Empty. No PDF signature requested) | Enter the path to an existing .p12 or .pfx file or browse for it. | An unsupported key or a wrong password stops the run before evidence processing begins. |
| **Browse…** | PDF signing requires a PKCS#12 file with a certificate and an RSA private key. | Button | Choose a .p12 or .pfx file. | An unsupported key or a wrong password stops the run before evidence processing begins. |
| **Certificate password** | Unlocks the PKCS#12 file containing the RSA private key for PDF signing. | Optional (default: Empty) | Type the password in the masked field when the signing file requires it. | An unsupported key or a wrong password stops the run before evidence processing begins. |
| **Start review** | Starts analysis. The button is disabled with neither an evidence path nor a case folder, or with a blank output folder in standalone mode. | Button | Click after configuring the run. The form checks your settings before running. | - |
| **Cancel** | Requests a stop between files or during hashing, after a chunk. Partial reports can still be written. Later reporting stages do not check for cancellation. | Button | Click while analysis is running. | - |
| **Evidence IDs** | Shows available case IDs for evidence and registry results. Comparison needs a successfully hashed file, a registry match and a shared algorithm. | Button | Click the heading to expand or collapse the list. | - |
| **Open report** | Opens the statistics HTML page for the run. | Button | Click when a run result is available. | - |
| **Open log folder** | Opens the run's log folder. | Button | Click when a run result is available. | - |
| **Warnings** | Shows the warnings collected during analysis. Folder scans count skipped links and special entries here. See input_entry_skipped in the audit log for every path. | Button | Click the heading to collapse or expand the list when warnings are present. | - |
| **Item** | Shows the chain details available for an analyzed item. | Button | Click a filename in the results table. | - |
| **Chain** | Shows parsed certificate fields for a node of the selected chain. | Button | Click the certificate subject in the chain view. | - |
| **certificate.txt** | Shows the OpenSSL certificate text for the selected item when available. | Button | Click certificate.txt to expand or collapse the preview. | - |

What it writes and shows:

- A standalone run writes statistics and per-item reports to &lt;out&gt;/reports/&lt;RUN-ID&gt;/ and the tamper-evident audit.jsonl and supporting files to &lt;out&gt;/logs/&lt;RUN-ID&gt;/.
- A case run places reports/ and logs/ under &lt;case&gt;/runs/rv-certcheck/&lt;RUN-ID&gt;/ and appends to case-log.jsonl.
- The results show findings, chain checks and OpenSSL reasons with the configured anchors, time and purpose. A matching digest compares bytes to a recorded reference. It does not establish their origin or the truth of their content.
- The audit records hashes for environment.json, hashes.csv, generated item reports (custody, technical, summary), statistics reports and, when produced, chain.json and certificate.txt in items/&lt;item&gt;/. Open statistics.&lt;lang&gt;.html for the overview.
- Revocation and timestamp requests are independent. Set RV_NO_UPDATE_CHECK=1 before launch to skip the update check.
- Run verify-log separately on audit.jsonl. Success means no edited, deleted or reordered entry was detected. Detecting truncation or a full rewrite needs an outside anchor. The readable copy audit.log is not verified.

### Create

Manage an internal certificate authority (CA), generate a certificate request or create reproducible lab material. The operation record describes what the tool did.

1. For Issue, Revoke and CRL, open the relevant CA. Open or Verify can also be run on their own.
2. Set the Runs folder. To use a hardware token, enter a PKCS#11 module and list available tokens, or supply the module and serial in the wizard. After changing the module path, list tokens again before entering a PIN.
3. Switching to a CSR keeps earlier entries. Check the subject and SANs before issuing. Each blank field uses the CSR value. Each filled field replaces it.
4. A tls-server certificate needs at least one DNS or IP SAN, with or without a CSR.
5. Choose a wizard, fill in the fields for that operation and click Run. Enter passwords and PINs only in the masked fields.
6. Read the operation summary and use the links to inspect any files, report or logs.

| Field (as shown) | What it means | Required? | What to enter | Invalid when |
| --- | --- | --- | --- | --- |
| **CA folder** | Identifies the existing CA folder to open or verify. | Required | Type or browse to its path. Issue, Revoke and CRL work with the CA already opened. | For Open or Verify, the path must be nonempty and contain a CA folder the tool can read. |
| **Browse…** | Identifies the existing CA folder to open or verify. | Button | Choose in the Windows dialog. | - |
| **Open (pki show)** | Opens the entered CA folder and shows its metadata and issued certificates. | Button | Click with a CA path and a Runs folder. Disabled while an operation is running. | - |
| **Verify (pki verify)** | Checks the CA's issuance log hash chain and the recorded files it covers. The result describes these checks only. Opening or changing the CA clears the result. Verify again after each change. | Button | Click with a CA path and a Runs folder. Disabled while an operation is running. | - |
| **Runs folder (audit logs and reports)** | Sets where operation logs and reports go, including imports from Trust lists. | Required | Enter or browse to a writable folder. | A blank path is rejected. Initially rakvor-out. |
| **Browse…** | Sets where operation logs and reports go, including imports from Trust lists. | Button | Choose in the Windows dialog. | - |
| **PKCS#11 module, e.g. C:\Program Files\Yubico\Yubico PIV Tool\bin\libykcs11.dll** | Sets the PKCS#11 module path for listing and picking tokens. Changing the path clears the list and leaves filled wizards unchanged. | Required | Type the path of a PKCS#11 library, such as a .dll on Windows. After changing the module path, list tokens again before entering a PIN. | Required for List tokens. The path must identify a loadable PKCS#11 module. |
| **List tokens** | Lists slots and token serial numbers without asking for a PIN. Starting a new listing clears the previous results, even if the new listing fails. | Button | Click after entering the PKCS#11 module path. Disabled while an operation is running. After changing the module path, list tokens again before entering a PIN. | - |
| **New root** | Opens the wizard for creating an internal root CA and its key. | Button | Select to display the form. | - |
| **Import existing CA** | Opens the wizard for bringing an existing CA certificate and matching key under local management. | Button | Select to display the form. | - |
| **Issue** | Opens the wizard for issuing a certificate from the opened CA. | Button | Open an existing CA or create one before running this wizard. | - |
| **Revoke** | Opens the wizard for recording an issued certificate's revocation in the opened CA. | Button | Open the issuing CA before running this wizard. | - |
| **CRL** | Opens the wizard for signing a revocation list with the opened CA. | Button | Open the issuing CA before running this wizard. | - |
| **CSR** | Opens the wizard for generating a key and a PKCS#10 certificate signing request. | Button | Select to display the form. | - |
| **Lab set** | Opens the wizard for generating reproducible test material. The lab keys are public and are only for tests. | Button | Select to display the form. | - |
| **New CA folder** | Sets the destination for New root or Import existing CA. | Required | Enter a new or empty CA folder. | A blank path or a destination that already contains files is refused. |
| **CA id** | Names the CA being created or imported. | Required | Enter an identifier, e.g. lab-issuing-2026. | Required for New root and Import existing CA. A blank value is refused. |
| **Subject** | Sets the distinguished name for a root, a CSR or a certificate. When issuing from a CSR, leave this blank to keep its subject. An entry replaces the entire subject. | Required | Use comma-separated ATTRIBUTE=value pairs, e.g. C=CO,O=Example,CN=Lab CA. | A subject is required for New root, CSR and Issue without a CSR. Entries must be valid distinguished-name attributes. |
| **Key type** | Chooses the algorithm and size or curve for a new key. The examiner profile requires RSA. | Optional (default: rsa-4096 for New root, rsa-3072 for CSR. In Issue: p-384 for intermediate, p-256 for tsa and tls-server, rsa-3072 for code-signing and examiner) | Select a supported key type. The token must support it if used. | - |
| **Validity (days)** | Sets the requested validity period for a new root or issued certificate. | Required | Enter a positive whole number of days. | Blank, zero and non-integer values are rejected. Initially 7300 for New root and 825 for Issue. |
| **encrypted file** | Chooses between an encrypted file and a PKCS#11 token for the key. Examiner issuance always uses a file. | Optional (default: Encrypted file) | Select encrypted file. | - |
| **token** | Chooses between an encrypted file and a PKCS#11 token for the key. Examiner issuance always uses a file. | Optional (default: Encrypted file) | Select token. | - |
| **Key file** | Sets the destination for a new encrypted key. | Optional (default: New root: keys/&lt;CA-ID&gt;.key.p8 in the CA folder. Issue: a free name in the CA's subjects/ folder. CSR: the request path with extension key.p8) | For a new key, enter a path to a file that does not exist or leave it blank. | - |
| **Key password** | Protects a new encrypted key file. | Required | Enter the password in the masked field. A new file key requires a nonempty password and confirmation. | For new keys a blank password is refused. |
| **Again** | Confirms a new file-key password or the password for the examiner's PKCS#12 bundle. | Required | Re-enter the corresponding password in the masked field. | The two entries must match. |
| **PKCS#11 module** | Locates the PKCS#11 library for this wizard's key on a token. | Required | Enter a path or pick a token to copy its serial and the path of the module that listed it. Changing the module clears a picked serial and the PIN. | Token mode needs a loadable module and a token serial. |
| **Token serial** | Identifies the hardware token for the key. | Required | Enter the token's serial number, or pick a listed token. | In token mode an empty serial is refused, and the token must be available to the module. |
| **pick…** | Copies the serial and the path of the module that listed the token into the wizard. | Optional (default: No selection) | Select a serial number after listing tokens. After changing the module path, list tokens again before entering a PIN. | - |
| **Key label** | Gives a new token key a label or records an optional label for an imported key. | Optional (default: New root starts with the CA ID and appends the suffix below. Issue uses the profile and CSR uses csr-key. Import leaves it unset) | Enter a descriptive label. | For a root, the token key label always ends with " [root, --confirm-root]", even with a custom label. |
| **Token PIN** | Unlocks the token for a key operation. | Required | Enter the token's PIN in the masked field. Changing the module or the serial clears it. | New token keys require a nonempty PIN. |
| **I confirm: create the ROOT key on this token (--confirm-root)** | Confirms creation of a new root key on the selected token. | Required | Check the box only for the intended root token. | A token-backed New root operation is refused without confirmation. Initially unchecked. |
| **CA certificate** | Identifies the existing CA certificate to register in the new folder. | Required | Enter the certificate file path, e.g. issuing.crt. | The certificate must be readable, meet CA requirements and match the public key. |
| **Key file** | Locates the existing private key for CA import. | Required | the existing encrypted key (.p8 or .pfx) | Import requires a matching key file. |
| **Key password** | Unlocks the imported CA key. Encrypted PKCS#8 needs a nonempty password. PKCS#12 accepts a blank password only if it opens the file. | Optional (default: Empty) | Enter the existing key password in the masked field. | Even if import succeeds, Issue and CRL reject a blank password. For signing, protect the key with a nonempty password before import. |
| **Key id (CKA_ID, hex)** | Import compares the certificate with the token’s public key for this CKA_ID. | Required | Enter its hexadecimal PKCS#11 CKA_ID. | Import does not check whether the private key is available or can sign. |
| **Token PIN** | Leaving this field blank submits an empty PIN. Token policy determines whether it is accepted. | Optional (default: Empty) | Enter the token's PIN in the masked field. Changing the module or the serial clears it. | An authenticated session may skip PIN validation. Never guess a PIN. |
| **Profile** | Selects the profile for issuance. The opened CA must allow it. The client-internal profile is disabled pending a CP/CPS. | Optional (default: examiner) | Choose an enabled profile. Changing the profile resets the key type. | - |
| **SANs** | Sets subject alternative names. When issuing from a CSR, leave this blank to keep its SANs. Any entry replaces the entire list. | Optional (default: No form-supplied SANs) | Enter dns:, ip:, email: or uri: values separated by commas or spaces, e.g. dns:host.example.org. | A tls-server certificate needs at least one DNS or IP SAN, with or without a CSR. |
| **SANs** | Sets the subject alternative names for the server certificate. | Required | Enter dns:, ip:, email: or uri: values separated by commas or spaces, e.g. dns:host.example.org. | A tls-server certificate needs at least one DNS or IP SAN, with or without a CSR. |
| **From a CSR** | Uses an existing request for issuance. The examiner profile always creates a new file key. | Optional (default: Off) | Check to enter the CSR path. Earlier entries remain. Check the subject and SANs before issuing. | A blank subject or SAN field uses the corresponding CSR value. A filled field replaces it. |
| **Subject** | Leave this blank to keep the CSR subject. An entry replaces the entire subject. | Optional (default: Empty) | Use comma-separated ATTRIBUTE=value pairs, e.g. C=CO,O=Example,CN=Lab CA. | - |
| **request.csr** | Identifies the existing request when issuing from a CSR. | Required | Enter the path to the PKCS#10 request when the checkbox is on. | The request must be readable and pass the issuer's CSR checks. |
| **CA key password or PIN** | Unlocks the opened CA's signing key for Issue or CRL. | Required | Enter the CA key's password or token PIN in the masked field. Changing the CA folder clears it. | Issue and CRL reject an empty field. Token policy determines acceptance. An authenticated session may skip PIN validation. Never guess a PIN. |
| **.p12 password** | Protects the PKCS#12 bundle written for the examiner profile. | Required | Enter and confirm the password in the masked fields. | The examiner profile requires a nonempty password and matching confirmation. |
| **Certificate** | Identifies the issued certificate whose revocation will be recorded. | Required | Pick a certificate from the opened CA's list of issued, unrevoked certificates. | Select an issued serial that has not already been revoked. |
| **Reason** | Records the reason for revocation in the CA log. | Optional (default: unspecified) | Choose a reason from the list. | - |
| **Revoked at** | Sets the effective revocation time recorded by the CA. | Optional (default: Current time when left blank) | Enter a date (YYYY-MM-DD) or RFC 3339 timestamp, e.g. 2026-06-01T12:00:00Z. | - |
| **Next update in (days)** | Sets the number of days until the next CRL update. | Required | Enter a positive whole number of days. | Blank, zero and non-integer values are refused. Initially 30. |
| **CSR file to write** | Sets where the new certificate signing request is written. | Required | Enter an output file path, e.g. host.csr. | A nonempty output path is required. Choose a file that does not already exist. |
| **Set** | Selects the collection of lab cases to generate. | Optional (default: full) | Choose full or minimal. | - |
| **Seed** | Sets the seed for reproducible lab material. | Required | Enter a nonnegative integer. | Blank values and values outside the unsigned 64-bit range are rejected. Initially 1. |
| **Base time** | Sets the reference time for dates in the lab set. | Optional (default: 2026-01-01T00:00:00Z, also used if left blank) | Enter an RFC 3339 timestamp. | - |
| **Folder (empty or missing)** | Sets where the lab fixtures and expected findings are written. | Required | Enter the destination folder, e.g. lab-full-1. | A nonempty folder path is required. Choose a new or empty folder. |
| **Run** | Checks the active wizard's inputs and starts the operation. Disabled while another operation runs. | Button | Fill in the active wizard and the Runs folder. For Issue, Revoke or CRL, open the CA first. | - |
| **Open folder** | Opens the result folder reported by the operation, if available. | Button | Click after the operation returns a folder. | - |
| **Open report** | Opens the operation's report.txt. | Button | Click when the operation has a report folder. | - |
| **Open log folder** | Opens the log folder for the operation. | Button | Click when the operation has a log folder. | - |

What it writes and shows:

- Operations write report.json and report.txt under &lt;runs&gt;/reports/&lt;RUN-ID&gt;/ and a tamper-evident audit.jsonl under &lt;runs&gt;/logs/&lt;RUN-ID&gt;/.
- New root and Import write CA metadata, the public CA certificate and issued.jsonl in the chosen CA folder. Issue writes certificates in its certs/ folder and records issuance in issued.jsonl. Examiner issuance writes &lt;serial&gt;.p12 beside the new key file (by default in subjects/).
- Revoke records the revocation in issued.jsonl. CRL writes crl/&lt;number&gt;.crl and crl/latest.crl. New keys are written to the selected or default key file or created on the selected token.
- CSR writes the request to its chosen file. Lab set creates fixtures and expected_findings.json in its chosen folder. Lab keys are public.
- The audit records SHA-256 for environment.json and each report written. Depending on the operation, file_written records hashes when available for ca.json, CA and issued certificates, new encrypted key files, examiner PKCS#12, both CRL files, the CSR or expected_findings.json.
- Run verify-log separately on audit.jsonl. Success means no edited, deleted or reordered entry was detected. Detecting truncation or a full rewrite needs an outside anchor. The readable copy audit.log is not verified.

### Trust lists

Import and inspect local trust-list snapshots. The inventory records source details and an SHA-256 digest. It does not authenticate the list publisher or establish that a service is currently trusted.

1. Choose the snapshot folder and refresh it if needed.
2. Choose EU XML or Colombian CSV, select the local file and click Import.
3. Click the snapshot ID to view its metadata and services. Use the filter to narrow the results.
4. Select the anchor checkbox to use the snapshot as an anchor source in Analyze.

| Field (as shown) | What it means | Required? | What to enter | Invalid when |
| --- | --- | --- | --- | --- |
| **Snapshot folder** | Sets where trust-list snapshots are loaded and saved. | Optional (default: On Windows, %LOCALAPPDATA%/Rakvor/rv-certcheck/trust-lists. RV_CERTCHECK_DATA overrides the base folder) | Enter a folder path. Leaving the field refreshes the list. | - |
| **Refresh** | Reloads the snapshots from the entered folder. | Button | Click after changing the path or its contents. | - |
| **EU (LOTL / TL XML)** | Sets the import format to EU trust-list XML. | Optional (default: Selected) | Select for an EU LOTL or national TL in ETSI TS 119 612 XML format. | - |
| **Colombia (curated CSV)** | Sets the import format to the curated Colombian CSV. | Optional (default: Unselected) | Select for a CSV in the tool's Colombian format. See the CLI guide for column names. | - |
| **XML or CSV file** | Identifies the local trust-list source to import. | Required | Type or browse to the XML or CSV file that matches the selected format. | The file must exist and parse in the selected format. |
| **Browse…** | Identifies the local trust-list source to import. | Button | Choose in the Windows dialog. | - |
| **Import** | Imports a dated snapshot and records the source file's SHA-256. Import leaves the list's XAdES signature unverified. | Button | Choose the type and file and check the Runs folder on Create. Import is disabled while an operation is running. | - |
| **Snapshot** | Loads a stored snapshot and shows its metadata and services. | Button | Click a snapshot ID. The tool checks the stored data against its recorded SHA-256. | - |
| **anchor** | Adds or removes this snapshot as a source of trust anchors for Analyze. | Optional (default: Off until selected here or in Analyze) | Check or clear the box in the snapshot row. | - |
| **Filter** | Narrows the services shown for the selected snapshot. | Optional (default: Empty. All services are shown) | Type part of a name, provider, type, country or status. Matching ignores case. | - |

What it writes and shows:

- Import writes &lt;snapshot folder&gt;/&lt;eu or co&gt;/&lt;ID&gt;.json and its .json.sha256 sidecar. The snapshot records the source file's SHA-256 and the import time.
- The import also writes report.json, report.txt and a tamper-evident audit.jsonl under reports/&lt;RUN-ID&gt;/ and logs/&lt;RUN-ID&gt;/ in the Runs folder from Create.
- The snapshot view shows the stored service information and signature status. Import does not verify XAdES.
- The audit records SHA-256 for environment.json, each report written and the snapshot JSON when it can be hashed.
- Run verify-log separately on audit.jsonl. Success means no edited, deleted or reordered entry was detected. Detecting truncation or a full rewrite needs an outside anchor. The readable copy audit.log is not verified.

The evidence is never modified: Rakvor tools only read it. Every result is a signal, not a verdict: it says what was observed, not what it proves.
<!-- help:end -->
