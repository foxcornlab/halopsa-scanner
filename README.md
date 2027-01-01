# `halopsa-scanner`

Detection-only per-`CVE` triage for `HaloPSA` "`Halo2Shell`", the unauthenticated chain published `27 Dec 2026` that `Halo` confirms has been exploited on unpatched self-hosted instances. Two flaws, graded separately because their preconditions differ: `CVE-2026-160777` (`CVSS 3.1 9.8`), an authentication bypass in `/api/Tickets` with no login and no precondition, and `CVE-2026-160778` (`CVSS 4.0 9.2`), missing authorization in `/api/kbarticle/vote` that needs a particular knowledge base feedback configuration. Fixed builds are `2.250.115` (`stable`) and `2.264.9` (`beta`); every earlier stable or beta version is affected, and `Halo` patched its hosted instances by `28 Dec 2026 06:25 UTC`. `CISA` added `CVE-2026-160777` to `KEV` on `31 Dec 2026` (catalog `2026.12.31`), due `3 Jan 2027`, forensic triage required, ransomware use unknown; `CVE-2026-160778` is not in `KEV`. An earlier version of this `README` said neither `CVE` was in `KEV`, which was true of catalog `2026.12.29` and is now wrong for `160777`. `Halo`'s own compromise-assessment queries tell self-hosted customers to audit password resets and configuration changes back to `1 Nov 2026`, so patched-without-triage is now `KEV`-backed and the lookback starts there, not at the `27 Dec` exploit release. Nothing here sends a ticket, a vote, an import flag, `SQL`, or a `POST` of any kind: grading is operator-supplied version, channel and deployment plus posture, an optional single plain `GET` of the exact `URL` you give it, and a local `IIS` log hunt. Do not run the public exploit as a test, it is an intrusive exploit, not a passive check.

## `What it checks`

| `CVE` | `Endpoint` | `CVSS 3.1 / 4.0` | `Flaw` |
| --- | --- | --- | --- |
| `CVE-2026-160777` | `/api/Tickets` | `9.8 / 9.3` | Authentication bypass through the `Slack` import handling (`CWE-288`): an anonymous request is treated as a trusted import, then `SQL` as the `HaloPSA` database login, an administrator `API` application, admin password resets, ticket deletion, and in the public chain code execution on the `Windows` host |
| `CVE-2026-160778` | `/api/kbarticle/vote` | `8.1 / 9.2` | Missing authorization (`CWE-862`): a ticket created from negative knowledge base feedback processes additional actions without permission checks, only on instances with the required feedback configuration |

Fixed: `2.250.115` on the `stable` line, `2.264.9` on the `beta` line (`2.251.0` up to but not including `2.264.9` in the `CVE` records). Affected: every earlier stable or beta version, test and `UAT` servers included. Hosted instances were patched by `Halo` and grade `NOT_EXPOSED` for patching, with a review note, because unauthenticated functions were still disabled on `28 Dec 2026` and ticket creation failed during the outage. Whether `HaloITSM` or `HaloCRM` is affected is not publicly confirmed either way, so this scanner does not grade them.

## `Usage`

```bash
python3 halopsa_scanner.py --version 2.250.112 --channel stable --deployment self-hosted --internet yes --kb-feedback yes
python3 halopsa_scanner.py --version 2.260.0 --channel beta --deployment self-hosted   # above the stable floor, still vulnerable
python3 halopsa_scanner.py --version 2.250.115 --channel stable --deployment self-hosted --review done
python3 halopsa_scanner.py --deployment hosted --review done
python3 halopsa_scanner.py --url https://halo.example.com/   # one plain GET only
python3 halopsa_scanner.py --version 2.250.115 --channel stable --deployment self-hosted --logs u_ex261228.log
python3 halopsa_scanner.py --inventory-json fleet.example.json --json
python3 halopsa_scanner.py --list
```

Exit codes: `0` patched or not exposed, `1` vulnerable or log hit, `2` possible/mitigated/review-required/unknown (never read as clean), `3` usage error.

## `Traps`

* The channel trap. `2.260.0` is a higher number than `2.250.115` and is still vulnerable on the `beta` line, which fixes at `2.264.9`. Never grade a beta build on the stable floor or the other way round. Channel is a required input here: an unstated channel in the ambiguous zone grades `REVIEW_REQUIRED`, and a `stable` claim inside the `2.251.0`+ beta range grades `REVIEW_REQUIRED` too, because the channel is probably wrong.
* The hosted trap. Hosted `HaloPSA` was patched by `Halo` by `28 Dec 2026 06:25 UTC` with no compromise evidence found, so there is nothing to install. That does not make it clean by default: unauthenticated functions stayed disabled and tickets went missing during the outage, so hosted without `--review done` grades `REVIEW_REQUIRED`. The reverse mistake is worse, assuming a self-hosted server was covered by `Halo`'s patch.
* The upgraded trap. `Halo` asks every self-hosted customer to run its compromise checks regardless of when they patched, because upgrading does not remove an attacker who already got in. An `API` key, a changed password or a `Windows` account left behind can still work after the update, and the upgrade itself can overwrite evidence, so copy the `IIS` logs and any `SentItems` folders and back up the database **before** upgrading. A fixed version without `--review done` grades `PATCHED_REVIEW_REQUIRED`.
* The cutoff trap. A server that was publicly accessible while unpatched after `28 Dec 2026 08:00 UTC` should stay offline until it is patched **and** checked, per `Halo`. Patching it this morning and reconnecting it without the checks is exactly the sequence `Halo` warns against. `--exposed-after-cutoff yes` carries that note into the verdict.
* The precondition trap. `CVE-2026-160778` needs the required feedback configuration, which the `CVE` record does not spell out. `--kb-feedback no` grades that `CVE` `NOT_EXPOSED`, never `PATCHED`, and `CVE-2026-160777` still grades `VULNERABLE` on the same server. Unconfirmed feedback grades `POSSIBLE`. No source reports attacks using `CVE-2026-160778`; the exploitation `Halo` and `Huntress` report is the `/api/Tickets` chain.
* The stopgap trap. Blocking `POST /api/tickets` and `POST /api/kbarticle/vote` at a `WAF` was `Halo`'s interim rule and grades `MITIGATED`, never patched. The same goes for taking the server offline and for turning on the three portal login settings `Huntress` lists. Also check the database account: `Halo` recommends it hold no `sysadmin` role with `xp_cmdshell` disabled, and `--db-sysadmin yes` or `--xp-cmdshell enabled` flags that widening.
* The stored-credentials trap. `HaloPSA` holds client details plus `Microsoft 365`, `RMM` and billing secrets for every client an `MSP` serves. If compromise is suspected, isolate the host, preserve the logs, contact `Halo` support, and rotate every stored password, `API` key and secret from a clean machine. Patching alone does not close that.

## `Log hunt`

`--logs` reads `IIS` logs locally and hunts what `Halo` names: a request path containing `/Attachments/SentItems/` (the strongest sign, normal use does not request it), the `Halo2Shell` user agent, `bulkresponse=true`, the tool's default record names (`HALOPSA-OP-`, `HALOPSA operator temporary API key`, `RAVEN-WKHTML-`, `halopsa-lab.invalid`, `===OUTER_PRIVESC_DONE===`), the four addresses `Halo` published on `28 Dec 2026`, and the three-request sequence the tool cannot skip: several `POST /api/Tickets`, then `POST /api/EmailStore`, then `POST /api/EmailTemplate/preview`, from one client address, a non-browser client, answered in the `200`s, inside ten minutes where the log is timed. Several ticket posts alone can be your portal or a known integration; the sequence is what matters. Search every log you hold, not only the days since `27 Dec 2026`, and check by hand for unknown `API` applications, admin password changes since `1 Nov 2026`, unexpected `web.config` or script files under `SentItems`, new `Windows` accounts, services and scheduled tasks. A clean result lowers the chance of compromise, it does not rule it out: the tool deletes some of its own records and its default names can be changed.

## `Tests`

```bash
python3 -m unittest discover -s tests -v
```

`22` tests: stable and beta floors, the beta-above-stable-floor trap, unknown channel and mismatched channel `REVIEW_REQUIRED`, feedback precondition split per `CVE`, hosted not-exposed with review, `WAF` block mitigated, cutoff and database-privilege notes, patched-without-review, the three-request sequence with browser-traffic and single-ticket negatives, marker hits, a mock-server probe asserting exactly one plain `GET` with no query added, `CLI` exit codes, and inventory mode.

## `Sources`

* `Halo` checking guide and status page (`28 Dec 2026`): fixed builds `2.250.115` / `2.264.9`, every earlier stable or beta version affected, hosted patched by `06:25 UTC`, exploitation observed on some unpatched self-hosted instances at `15:58 UTC`, the `08:00 UTC` cutoff, evidence preservation, the three-request sequence and indicators
* `VulnCheck` `CVE` records (`28 Dec 2026 21:24-21:25 UTC`): `CVE-2026-160777` and `CVE-2026-160778`, `CVSS 3.1` and `4.0` scores, affected ranges including beta `2.251.0` to before `2.264.9`, feedback-configuration precondition
* `Huntress` (`28 Dec 2026`): attacks from `08:47 UTC`, one organisation, `223` requests from three addresses, portal login settings, stored-credential rotation
* `The Hacker News`, `Precursor Security`, `Search and Shield` (`28-29 Dec 2026`): corroboration of the timeline, indicators and patch order
* `CISA KEV` catalog `2026.12.31` (`31 Dec 2026`): `CVE-2026-160777` added, due `3 Jan 2027`, forensic triage required; `CVE-2026-160778` not listed. `Halo` compromise-assessment queries: audit password resets and configuration changes back to `1 Nov 2026`

Where sources disagree, this scanner says so: `Ostorlab` still reported no confirmed in-the-wild exploitation as of `29 Dec 2026`, while `Halo` itself and `Huntress` reported exploitation on `28 Dec 2026`, so the vendor and the incident responder are followed. Early coverage, including `The Hacker News` on `29 Dec 2026`, said the flaw had no `CVE`; that was true when written and is out of date since `VulnCheck` published both ids on `28 Dec 2026`. `Halo`'s checking guide names neither id, so the endpoint-to-`CVE` mapping follows the `CVE` records.

## `Related work`

No `nuclei` template for `CVE-2026-160777` or `CVE-2026-160778` was found on `30 Dec 2026` (code search `0` for both), and no prior `foxcornlab` `Halo` coverage existed. If a template lands upstream, this stays the standalone counterpart: per-`CVE`, per-channel grading plus posture and the log sequence, without ever sending a ticket.

## `Thanks to`

* `Halo` security team — for the checking guide, the named indicators and the plain "upgrading does not remove an attacker" warning
* `Huntress` — for the live exploitation telemetry and the stored-credential rotation advice
* `Sean Bales` — for publishing the research that forced the fix into the open

Educational and defensive use only. This tool detects exposure, it does not exploit anything. If you run self-hosted `HaloPSA` anywhere reachable, take it offline, preserve the evidence, install `2.250.115` or beta `2.264.9`, then run `Halo`'s compromise checks before reconnecting it, including on the servers you already upgraded.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
