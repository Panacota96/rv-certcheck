# Case folder

Every Rakvor tool can work alone (`--out DIR`). In a real engagement the tools share **one case folder**
(`--case-dir`): the **intake** tool (rv-hashinv) registers each evidence file once and gives it an evidence id
(`E0001`, `E0002`, …); every later **analysis** tool, RV CertCheck among them, re-hashes each file, compares it
with that registry and links its own audit chain to the case. A reviewer can then follow one certificate, CRL or
timestamp token from intake to the last report, across tools, and check that nothing changed in between.

```mermaid
flowchart LR
    E[(Evidence<br/>read-only)] --> H["rv-hashinv (intake)<br/>--case-dir CASE"]
    H --> R[["evidence/registry.json<br/>E0001…: path, size, hashes"]]
    H --> CL[["case-log.jsonl<br/>hash-chained"]]
    R --> P["rv-certcheck analyze (analysis)<br/>--case-dir CASE"]
    P -->|re-hash + compare| R
    P --> CL
    H --> RH["runs/rv-hashinv/RUN-ID/"]
    P --> RP["runs/rv-certcheck/RUN-ID/<br/>+ chain.json, certificate.txt"]
```

Only `analyze` uses the case folder. The creation commands (`pki`, `csr`, `lab`, `keys`, `tokens`) and
`trust-list` are not case work: they write standalone runs (`--out`), and a CA folder is never a case folder.

The contract (schemas, events, rules) is the same in the Rust and Python profiles, and a case written by one is
read and extended by the other (tested in CI when both are present).

## Layout (`rakvor.case/1`)

```text
<CASE>/
  case.json                   {"schema":"rakvor.case/1","case_id","jurisdiction","created_utc",
                               "created_by":{"tool","version","run_id","actor"}}       (written once)
  case-log.jsonl              hash-chained case log (same algorithm as audit.jsonl), append-only
  case-log.lock               exists only while a tool appends (created exclusively, then removed)
  evidence/registry.json      {"schema":"rakvor.registry/1","items":[{"evidence_id","path","size","hashes",
                               "registered_by":{"tool","version","run_id","audit_seq"},"registered_utc"}]}
  evidence/registry.csv       evidence_id,path,size,<algorithms>,run_id
  runs/<tool>/<RUN-ID>/logs/     audit.jsonl, audit.log, hashes.csv, environment.json, timestamp-*.tsr|.json
  runs/<tool>/<RUN-ID>/reports/  statistics.*, items/<NNNNN>-<NAME>/{technical,summary,custody}.*
                                 (rv-certcheck adds chain.json and certificate.txt per cryptographic item)
```

JSON schemas: [case.schema.json](../schemas/case.schema.json) and [registry.schema.json](../schemas/registry.schema.json).

## Using it

```bash
# 1. Intake: rv-hashinv opens the case and registers the evidence (creates case.json)
rv-hashinv scan -i D:\evidence -r --case-dir E:\CASE-014 --case CASE-014 --jurisdiction fr
# 2. Analysis: every registered item is re-hashed, compared with the registry, then analysed as certificate evidence
rv-certcheck analyze --case-dir E:\CASE-014 --anchor D:\roots\ca-root.pem --at 2025-03-14 --crl D:\rev\ca.crl
# 3. Re-examine two registered items with another anchor or date
rv-certcheck analyze --case-dir E:\CASE-014 --evidence E0001,E0002 --anchor tl:eu@latest
# 4. Check the whole case before handing it over
rv-certcheck verify-case E:\CASE-014 --rehash
```

The anchors, `--crl` and `--ocsp` files are **not** evidence of the case: they are recorded with their SHA-256 in
the run's audit entry `validation_options`, not in the registry. Keep copies of them with the case file. A CRL or
OCSP response that is itself evidence should go through intake like any other item; every CRL and OCSP item of
the run is used as a revocation source.

In the GUI, fill **Case folder** in section 1. The output folder is then derived (`<case>/runs/rv-certcheck/<RUN-ID>`)
and locked, the change is audited (`ui_case_dir_changed`), and the result panel lists the evidence id of every
item.

| Option | Meaning |
| --- | --- |
| `--case-dir DIR` | Work in this case folder (created when it has no `case.json`, with no registered items: every input is then reported `EVIDENCE_NOT_IN_CASE_REGISTRY`). `--out` is not used. |
| `--case ID` | Names the case at creation; afterwards it must match `case.json` (or be left out). |
| `--jurisdiction co\|fr` | Set at creation; later runs use the case's jurisdiction for custody forms. |
| `--evidence E0001,E0007` | Examine these registered items (no `--input` needed). |
| no `--input` | Every registered item is examined. |

## Roles

The role is one constant: `CASE_ROLE` (`src/core/src/lib.rs`) and `"case_role"` in `.forge.json`. **RV CertCheck
is `analysis`**: it never writes the registry. Both behaviours live in the shared code and are tested in both
profiles.

| | Intake (rv-hashinv) | Analysis (RV CertCheck) |
| --- | --- | --- |
| Registry | Registers every successfully hashed item | Never writes it |
| Same path, same content | Keeps the existing id (`already_registered`) | `evidence_verified_against_case` (match) |
| Same path, other content | New id + finding `REGISTRY_PATH_CONTENT_CHANGED` (medium) | Finding `EVIDENCE_HASH_MISMATCH_WITH_CASE` (**high**); the analysis still runs |
| Not in the registry | Registered (new id) | Finding `EVIDENCE_NOT_IN_CASE_REGISTRY` (medium) |
| Matching order | — | `--evidence` id, else same path, else same content |

**Hash algorithms.** A case run always includes at least one algorithm present in every registered item. If the
user picked a disjoint set, SHA-256 (or the registry's algorithm) is added — or replaces the second choice, since
the two-algorithm limit still holds — and the change is audited as `case_algorithm_added`.

## Events

```mermaid
sequenceDiagram
    participant T as Tool run
    participant L as case-log.lock
    participant C as case-log.jsonl
    participant R as registry.json
    participant A as runs/tool/RUN/logs/audit.jsonl
    T->>L: create (exclusive)
    T->>C: verify chain + registry digest
    T->>C: run_started {run_dir, role}
    T->>L: remove
    T->>A: run_started, case_linked {case_log_head_at_start}
    T->>A: item_hashed … evidence_verified_against_case / evidence_registered
    opt intake
        T->>L: create
        T->>R: add new ids, write registry.json + .csv
        T->>C: evidence_registered {evidence_ids, added, registry_sha256}
        T->>L: remove
    end
    T->>A: … run_finished (final audit head)
    T->>L: create
    T->>C: run_finished {audit_head, audit_entries, status, totals, verification}
    T->>L: remove
```

| Case-log event | Written by | Details |
| --- | --- | --- |
| `case_created` | first tool | case_id, jurisdiction, schema, `case_json_sha256`, `registry_sha256: null` |
| `run_started` | every tool | tool, version, `run_dir` (relative), frontend, role, evidence_ids |
| `evidence_registered` | intake tool only | evidence_ids (all of this run), added (new ones), registry_items, `registry_sha256` |
| `run_finished` | every tool, also after a cancel or a failure | status `completed`/`cancelled`/`failed`, `audit_head`, `audit_entries`, timestamp_status, totals, verification {registered, added, verified, mismatched, unregistered} |

Run audit (`audit.jsonl`) events added by the case folder: `case_linked` (entry #2, right after `run_started`),
`case_algorithm_added`, `evidence_registered`, `evidence_verified_against_case`, `evidence_not_in_case_registry`.

**The two chains vouch for each other.** `case_linked.case_log_head_at_start` is the hash of the run's
`run_started` entry in the case log; `run_finished.audit_head` in the case log is the hash of the run's final audit
entry. Editing either side breaks a link.

## Safety rules

- **A broken case is never extended.** Before every append a tool re-verifies the case-log chain, `case.json`
  (digest at creation) and the registry digest; on failure it stops with exit code 3 and writes nothing.
- **One writer at a time.** Appends happen under `case-log.lock` (created exclusively). A tool waits up to 30 s for
  another one; a lock older than 10 minutes is reported as *stale* with its owner, and is **never deleted
  automatically** — a person decides.
- **Only the intake tool writes the registry**, and every change records its new SHA-256 in the case log.
- **Reports name the evidence id** of each item; the custody form uses the case id, the evidence id and the intake
  date from the registry.

## How a reviewer verifies a case

```mermaid
flowchart TB
    A["verify-case CASE"] --> B{"case-log.jsonl<br/>chain intact?"}
    B -- no --> X["BROKEN (exit 3)"]
    B -- yes --> C{"case.json and registry.json<br/>match recorded digests?"}
    C -- no --> X
    C -- yes --> D["for every run_started"]
    D --> E{"run audit.jsonl intact,<br/>timestamps valid?"}
    E -- no --> X
    E -- yes --> F{"case_linked → run_started<br/>and run_finished → final audit entry?<br/>every run folder announced?"}
    F -- no --> X
    F -- yes --> R{"every output the run's<br/>audit.jsonl records unchanged?"}
    R -- no --> X
    R -- yes --> G{"--rehash: reachable evidence<br/>matches the registry?"}
    G -- no --> X
    G -- "yes / not asked" --> OK["OK (exit 0)<br/>warnings: runs without run_finished,<br/>items not reachable"]
```

1. `rv-certcheck verify-case <CASE>` (any Rakvor tool has it; they agree). Exit 0 = intact, 3 = broken, 1 = not a
   case folder. Only `timestamp_obtained` may follow a run's recorded final entry (a delayed timestamp). Every
   output file a run's audit log records (reports, `hashes.csv`, `environment.json`) is re-hashed: an edited,
   deleted or replaced output is exit 3, named as `run <RUN-ID>: output reports/…`.
   `--rehash` also re-hashes every registered item still reachable at its registered path (the latest registration
   of a path) and compares it with the registry: a difference is exit 3, an unreachable item a warning.
   With `--tsa-ca <CA bundle>` the certificate of every timestamp's authority must chain to a trusted one.
   `rv-certcheck verify-log <CASE>/runs/<tool>/<RUN-ID>/logs` checks one run and anchors its end to `run_finished` in
   the case log.
   What `verify-case` reports besides:

   | Observation | Result |
   | --- | --- |
   | Registry, case log and the log of the registering run do not agree, in either direction: an item whose path, hashes or origin differ from what the run logged, an item that is missing or that no run added, a registration in one log that the other does not hold | problem |
   | A run folder that the case log does not announce | problem: its entries were removed, or the folder was added |
   | A run that finished, without `run_finished` in the case log | problem: the entry was removed, or the app stopped between the two writes |
   | A `run_dir` that is not this run's folder in the case, or a link on the way | problem; it is not opened |
   | A `review.jsonl` that was edited or belongs to another run | problem |
   | A file in `reports/` or `logs/` that the audit log does not record | warning with its name |
   | A registered item on a network path | warning; opened only with `--rehash --allow-network-paths` |
   | A registered item on a device path, or behind a link that cannot be read | warning; never opened |
   | `evidence/registry.csv` that differs from `registry.json` | warning |
   | A file in `runs/` that is no run folder (`.DS_Store`, `desktop.ini`) | warning |
   | A timestamp whose authority was not checked | warning |

   Nothing in a case is signed with a secret key: someone who rewrites **all** its logs, or cuts them at the end
   together with the run folders, leaves a case that verifies. The output says so every time and prints the final
   hash of the case log: write it down outside the case (in the minutes, for example) and compare it later. A run does not open a registered network or device path by itself either: add the file, or its
   folder, to the inputs.
2. Independently of any Rakvor binary: `python tests/verify_chain.py <CASE>/runs/<tool>/<RUN-ID>/logs` re-checks a
   run (chain, hash register and every output its audit log records); the case log uses the same chain rule, and
   `sha256sum evidence/registry.json` must equal the last
   `registry_sha256` in `case-log.jsonl`.
3. Re-hash the evidence with any tool and compare it with `evidence/registry.csv` (or `verify-case --rehash`).
4. `python tests/validate_reports.py <CASE>` validates `case.json`, `registry.json` and every JSON report against
   `schemas/`.
