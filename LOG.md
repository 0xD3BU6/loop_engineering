# Work log

Append-only journal of finished work bulks, so anyone (human or agent) can catch up fast.
Newest at the BOTTOM. Append an entry whenever a bulk of work wraps (ideally right before
the commit that ships it). Keep entries SHORT: header line + What + Refs, nothing else.

**Entry grammar** (strict, one header line per entry):
```
## YYYY-MM-DD · Short title · #tag1 #tag2
What: 1-2 lines, outcome first.
Refs: [doc](path) (new|updated), repo PR/commit links.
```

**Tags** (reuse before inventing): add your own as loops emerge, e.g.
#analysis #product #content #infra #skill #research #ops #revenue #growth

**Retrieval recipes** (macOS; entry headers always start `## 20`):
```bash
# index of all entries (one line each)
grep '^## 20' LOG.md
# last 5 entries, full
tail -r LOG.md | awk '{print} /^## 20/{c++; if(c==5) exit}' | tail -r
# all entries about a topic
awk '/^## 20/{p=/#product/} p' LOG.md
# entries from a month
awk '/^## 20/{p=/^## 2026-06/} p' LOG.md
```

---

## 2026-06-21 · Malware intel loop architecture · #infra #analysis
What: Added a metadata-only MalwareBazaar IOC reporting loop, GitHub Actions publishing workflow, and defensive safety boundary for raw sample handling.
Refs: [domain](domains/malware-intel/README.md) (new), [architecture](docs/malware-intel-architecture.md) (new), [reports](reports/README.md) (new)

## 2026-06-21 · AI harness runner · #infra #ops
What: Added a one-command harness runner and CommandCode prompt contract for autonomous metadata-only report generation and optional git publishing.
Refs: [harness](harness/README.md) (new), [runner](scripts/run_malware_intel_loop.py) (new)

## 2026-06-21 · GitHub push trigger · #infra #ops
What: Added a guarded push trigger so pushes to main start the malware-intel loop without recursively retriggering on generated report commits.
Refs: [workflow](.github/workflows/malware-intel.yml) (updated), [harness](harness/README.md) (updated)

## 2026-06-21 · Autonomous harness loop · #infra #ops
What: Added autonomous prompt/state generation so CommandCode can continue the malware-intel loop without human intervention inside its token/time budget.
Refs: [autonomous prompt](harness/autonomous-commandcode-prompt.md) (new), [MCP recommendations](harness/mcp-recommendations.md) (new), [runner](scripts/run_malware_intel_loop.py) (updated)

## 2026-06-21 · Autonomous workflow output · #infra #ops
What: Updated GitHub Actions to generate and commit autonomous next-prompt state while ignoring those generated files for recursive push triggers.
Refs: [workflow](.github/workflows/malware-intel.yml) (updated), [harness](harness/README.md) (updated)

## 2026-06-21 · Static source analysis · #analysis #infra
What: Added an inert source-code malware analyzer for URLs, IPs, domains, execution patterns, and obfuscation indicators without dynamic testing.
Refs: [analyzer](src/loop_engineering/static_code_analysis.py) (new), [architecture](docs/malware-intel-architecture.md) (updated)

## 2026-06-21 · Technical blog and YARA outputs · #analysis #content
What: Added generated technical analysis blog Markdown and YARA rule outputs for both metadata reports and static source-code analysis.
Refs: [IOC renderer](src/loop_engineering/ioc.py) (updated), [static analyzer](src/loop_engineering/static_code_analysis.py) (updated), [reports schema](reports/README.md) (updated)

## 2026-06-21 · Multi-agent supervisor · #infra #ops
What: Added an outer CommandCode supervisor that launches fresh workers with the generated next prompt and continues after pushed state advances.
Refs: [supervisor](scripts/commandcode_supervisor.py) (new), [supervisor docs](harness/multi-agent-supervisor.md) (new)

## 2026-06-21 · Sample-by-sample technical reports · #analysis #content
What: Replaced aggregate-only MalwareBazaar technical blogs with per-sample sections containing metadata, IOC tables, assessments, and exact-hash YARA rules.
Refs: [IOC renderer](src/loop_engineering/ioc.py) (updated), [reports schema](reports/README.md) (updated)

## 2026-06-21 · Real single-sample analysis loop · #analysis #infra
What: Added a one-sample static analysis loop that downloads exactly one quarantined sample, analyzes bytes/strings/source statically, verifies sanitized outputs, and prepares the next prompt.
Refs: [single-sample runner](scripts/run_single_sample_loop.py) (new), [sample analyzer](src/loop_engineering/sample_static_analysis.py) (new), [verifier](scripts/verify_single_sample_report.py) (new)
## 2026-06-20 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 625 IOCs.
Refs: [reports/2026-06-20](reports/2026-06-20) (generated)
## 2026-06-20 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 626 IOCs.
Refs: [reports/2026-06-20](reports/2026-06-20) (generated)
## 2026-06-20 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 626 IOCs.
Refs: [reports/2026-06-20](reports/2026-06-20) (generated)
## 2026-06-20 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 628 IOCs.
Refs: [reports/2026-06-20](reports/2026-06-20) (generated)
## 2026-06-21 · Single-sample static malware analysis · #analysis #ops
What: Analyzed one MalwareBazaar sample statically (daf2410a4e6da576, family `RemcosRAT`) and generated blog, IOC JSON, YARA, and reviewer prompt.
Refs: [reports/2026-06-21/samples/daf2410a4e6da576f80df9cfd4b69eb8b2ee74c49948a501d6618063c7950437](reports/2026-06-21/samples/daf2410a4e6da576f80df9cfd4b69eb8b2ee74c49948a501d6618063c7950437) (generated)
## 2026-06-21 · Single-sample static malware analysis · #analysis #ops
What: Analyzed one MalwareBazaar sample statically (daf2410a4e6da576, family `RemcosRAT`) and generated blog, IOC JSON, YARA, and reviewer prompt.
Refs: [reports/2026-06-21/samples/daf2410a4e6da576f80df9cfd4b69eb8b2ee74c49948a501d6618063c7950437](reports/2026-06-21/samples/daf2410a4e6da576f80df9cfd4b69eb8b2ee74c49948a501d6618063c7950437) (generated)
## 2026-06-21 · Single-sample static malware analysis · #analysis #ops
What: Analyzed one MalwareBazaar sample statically (8985fe09d5b08240, family `Mirai`) and generated blog, IOC JSON, YARA, and reviewer prompt.
Refs: [reports/2026-06-21/samples/8985fe09d5b08240ba19c5bb2d1db585be19690dd63ab4b5b777484d73875bc9](reports/2026-06-21/samples/8985fe09d5b08240ba19c5bb2d1db585be19690dd63ab4b5b777484d73875bc9) (generated)
## 2026-06-21 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 646 IOCs.
Refs: [reports/2026-06-21](reports/2026-06-21) (generated)
## 2026-06-21 · Single-sample static malware analysis · #analysis #ops
What: Analyzed one MalwareBazaar sample statically (2b48b4d74ec2b1cf, family `RemcosRAT`) and generated blog, IOC JSON, YARA, and reviewer prompt.
Refs: [reports/2026-06-21/samples/2b48b4d74ec2b1cfbd9e732c2b4d1c58c82882007ab5624c74b15657feb9641d](reports/2026-06-21/samples/2b48b4d74ec2b1cfbd9e732c2b4d1c58c82882007ab5624c74b15657feb9641d) (generated)
## 2026-06-21 · Single-sample static malware analysis · #analysis #ops
What: Analyzed one MalwareBazaar sample statically (ea2b1c6fa88da27a, family `unknown`) and generated blog, IOC JSON, YARA, and reviewer prompt.
Refs: [reports/2026-06-21/samples/ea2b1c6fa88da27a58e92ee93b752180fb6ca0badb297c3771a0f0adb4e49f0b](reports/2026-06-21/samples/ea2b1c6fa88da27a58e92ee93b752180fb6ca0badb297c3771a0f0adb4e49f0b) (generated)
## 2026-06-21 · Single-sample static malware analysis · #analysis #ops
What: Analyzed one MalwareBazaar sample statically (76771c0cfe10218f, family `unknown`) and generated blog, IOC JSON, YARA, and reviewer prompt.
Refs: [reports/2026-06-21/samples/76771c0cfe10218fc1e8ba4ad2adfde996e1f5fd4b9987294da57e5b2a496e50](reports/2026-06-21/samples/76771c0cfe10218fc1e8ba4ad2adfde996e1f5fd4b9987294da57e5b2a496e50) (generated)
## 2026-06-21 · Single-sample static malware analysis · #analysis #ops
What: Analyzed one MalwareBazaar sample statically (4374049d24a766ea, family `unknown`) and generated blog, IOC JSON, YARA, and reviewer prompt.
Refs: [reports/2026-06-21/samples/4374049d24a766eac84cdd1995bbd236d14956a11123de0402a8cd4669aa0be0](reports/2026-06-21/samples/4374049d24a766eac84cdd1995bbd236d14956a11123de0402a8cd4669aa0be0) (generated)
## 2026-06-21 · Single-sample static malware analysis · #analysis #ops
What: Analyzed one MalwareBazaar sample statically (33b554e0ba3a5c40, family `unknown`) and generated blog, IOC JSON, YARA, and reviewer prompt.
Refs: [reports/2026-06-21/samples/33b554e0ba3a5c402fe0442d2f98e72d18f5cb9e2c4ead4bfa6d1a0fe9bfb482](reports/2026-06-21/samples/33b554e0ba3a5c402fe0442d2f98e72d18f5cb9e2c4ead4bfa6d1a0fe9bfb482) (generated)
## 2026-06-21 · Single-sample static malware analysis · #analysis #ops
What: Analyzed one MalwareBazaar sample statically (409f260ddaaf0190, family `unknown`) and generated blog, IOC JSON, YARA, and reviewer prompt.
Refs: [reports/2026-06-21/samples/409f260ddaaf01908f13af576dd0e8e9cfbc7fea549f1f461fea0cb2d5d4b8bc](reports/2026-06-21/samples/409f260ddaaf01908f13af576dd0e8e9cfbc7fea549f1f461fea0cb2d5d4b8bc) (generated)
## 2026-06-21 · Single-sample static malware analysis · #analysis #ops
What: Analyzed one MalwareBazaar sample statically (2011c98d44911abf, family `NanoCore`) and generated blog, IOC JSON, YARA, and reviewer prompt.
Refs: [reports/2026-06-21/samples/2011c98d44911abf78217ecc29dadb6c1dcb28506ac4970a1937eee54ccc31af](reports/2026-06-21/samples/2011c98d44911abf78217ecc29dadb6c1dcb28506ac4970a1937eee54ccc31af) (generated)
## 2026-06-22 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 639 IOCs.
Refs: [reports/2026-06-22](reports/2026-06-22) (generated)
## 2026-06-24 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 648 IOCs.
Refs: [reports/2026-06-24](reports/2026-06-24) (generated)
## 2026-06-25 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 659 IOCs.
Refs: [reports/2026-06-25](reports/2026-06-25) (generated)
## 2026-06-26 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 631 IOCs.
Refs: [reports/2026-06-26](reports/2026-06-26) (generated)
## 2026-06-27 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 633 IOCs.
Refs: [reports/2026-06-27](reports/2026-06-27) (generated)
## 2026-06-28 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 651 IOCs.
Refs: [reports/2026-06-28](reports/2026-06-28) (generated)
## 2026-06-29 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 619 IOCs.
Refs: [reports/2026-06-29](reports/2026-06-29) (generated)
## 2026-06-30 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 627 IOCs.
Refs: [reports/2026-06-30](reports/2026-06-30) (generated)
## 2026-07-01 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 638 IOCs.
Refs: [reports/2026-07-01](reports/2026-07-01) (generated)
## 2026-07-02 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 561 IOCs.
Refs: [reports/2026-07-02](reports/2026-07-02) (generated)
## 2026-07-03 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 626 IOCs.
Refs: [reports/2026-07-03](reports/2026-07-03) (generated)
## 2026-07-04 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 626 IOCs.
Refs: [reports/2026-07-04](reports/2026-07-04) (generated)
## 2026-07-05 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 692 IOCs.
Refs: [reports/2026-07-05](reports/2026-07-05) (generated)
## 2026-07-06 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 647 IOCs.
Refs: [reports/2026-07-06](reports/2026-07-06) (generated)
## 2026-07-07 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 643 IOCs.
Refs: [reports/2026-07-07](reports/2026-07-07) (generated)
## 2026-07-08 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 670 IOCs.
Refs: [reports/2026-07-08](reports/2026-07-08) (generated)
## 2026-07-10 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 622 IOCs.
Refs: [reports/2026-07-10](reports/2026-07-10) (generated)
## 2026-07-11 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 693 IOCs.
Refs: [reports/2026-07-11](reports/2026-07-11) (generated)
## 2026-07-12 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 630 IOCs.
Refs: [reports/2026-07-12](reports/2026-07-12) (generated)
## 2026-07-13 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 653 IOCs.
Refs: [reports/2026-07-13](reports/2026-07-13) (generated)
## 2026-07-14 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 661 IOCs.
Refs: [reports/2026-07-14](reports/2026-07-14) (generated)
## 2026-07-15 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 674 IOCs.
Refs: [reports/2026-07-15](reports/2026-07-15) (generated)
## 2026-07-16 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 625 IOCs.
Refs: [reports/2026-07-16](reports/2026-07-16) (generated)
## 2026-07-17 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 644 IOCs.
Refs: [reports/2026-07-17](reports/2026-07-17) (generated)
## 2026-07-18 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 599 IOCs.
Refs: [reports/2026-07-18](reports/2026-07-18) (generated)
## 2026-07-19 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 623 IOCs.
Refs: [reports/2026-07-19](reports/2026-07-19) (generated)
## 2026-07-20 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 652 IOCs.
Refs: [reports/2026-07-20](reports/2026-07-20) (generated)
## 2026-07-21 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 648 IOCs.
Refs: [reports/2026-07-21](reports/2026-07-21) (generated)
## 2026-07-22 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 662 IOCs.
Refs: [reports/2026-07-22](reports/2026-07-22) (generated)
## 2026-07-23 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 657 IOCs.
Refs: [reports/2026-07-23](reports/2026-07-23) (generated)
## 2026-07-24 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 687 IOCs.
Refs: [reports/2026-07-24](reports/2026-07-24) (generated)
## 2026-07-25 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 651 IOCs.
Refs: [reports/2026-07-25](reports/2026-07-25) (generated)
## 2026-07-26 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 665 IOCs.
Refs: [reports/2026-07-26](reports/2026-07-26) (generated)
## 2026-07-27 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 672 IOCs.
Refs: [reports/2026-07-27](reports/2026-07-27) (generated)
## 2026-07-28 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 662 IOCs.
Refs: [reports/2026-07-28](reports/2026-07-28) (generated)
## 2026-07-29 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 639 IOCs.
Refs: [reports/2026-07-29](reports/2026-07-29) (generated)
## 2026-07-30 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 652 IOCs.
Refs: [reports/2026-07-30](reports/2026-07-30) (generated)
## 2026-07-31 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 660 IOCs.
Refs: [reports/2026-07-31](reports/2026-07-31) (generated)
## 2026-08-01 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 662 IOCs.
Refs: [reports/2026-08-01](reports/2026-08-01) (generated)
## 2026-08-02 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 507 IOCs.
Refs: [reports/2026-08-02](reports/2026-08-02) (generated)
## 2026-08-03 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 622 IOCs.
Refs: [reports/2026-08-03](reports/2026-08-03) (generated)
## 2026-08-04 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 637 IOCs.
Refs: [reports/2026-08-04](reports/2026-08-04) (generated)
## 2026-08-05 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 651 IOCs.
Refs: [reports/2026-08-05](reports/2026-08-05) (generated)
## 2026-08-06 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 641 IOCs.
Refs: [reports/2026-08-06](reports/2026-08-06) (generated)
## 2026-08-07 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 651 IOCs.
Refs: [reports/2026-08-07](reports/2026-08-07) (generated)
## 2026-08-08 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 634 IOCs.
Refs: [reports/2026-08-08](reports/2026-08-08) (generated)
## 2026-08-09 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 646 IOCs.
Refs: [reports/2026-08-09](reports/2026-08-09) (generated)
## 2026-08-10 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 620 IOCs.
Refs: [reports/2026-08-10](reports/2026-08-10) (generated)
## 2026-08-11 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 618 IOCs.
Refs: [reports/2026-08-11](reports/2026-08-11) (generated)
## 2026-08-12 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 660 IOCs.
Refs: [reports/2026-08-12](reports/2026-08-12) (generated)
## 2026-08-13 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 637 IOCs.
Refs: [reports/2026-08-13](reports/2026-08-13) (generated)
## 2026-08-14 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 669 IOCs.
Refs: [reports/2026-08-14](reports/2026-08-14) (generated)
## 2026-08-15 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 660 IOCs.
Refs: [reports/2026-08-15](reports/2026-08-15) (generated)
## 2026-08-16 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 652 IOCs.
Refs: [reports/2026-08-16](reports/2026-08-16) (generated)
## 2026-08-17 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 656 IOCs.
Refs: [reports/2026-08-17](reports/2026-08-17) (generated)
## 2026-08-18 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 609 IOCs.
Refs: [reports/2026-08-18](reports/2026-08-18) (generated)
## 2026-08-19 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 588 IOCs.
Refs: [reports/2026-08-19](reports/2026-08-19) (generated)
## 2026-08-20 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 598 IOCs.
Refs: [reports/2026-08-20](reports/2026-08-20) (generated)
## 2026-08-21 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 625 IOCs.
Refs: [reports/2026-08-21](reports/2026-08-21) (generated)
## 2026-08-22 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 643 IOCs.
Refs: [reports/2026-08-22](reports/2026-08-22) (generated)
## 2026-08-23 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 625 IOCs.
Refs: [reports/2026-08-23](reports/2026-08-23) (generated)
## 2026-08-24 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 612 IOCs.
Refs: [reports/2026-08-24](reports/2026-08-24) (generated)
## 2026-08-25 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 568 IOCs.
Refs: [reports/2026-08-25](reports/2026-08-25) (generated)
## 2026-08-26 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 664 IOCs.
Refs: [reports/2026-08-26](reports/2026-08-26) (generated)
## 2026-08-27 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 645 IOCs.
Refs: [reports/2026-08-27](reports/2026-08-27) (generated)
## 2026-08-28 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 580 IOCs.
Refs: [reports/2026-08-28](reports/2026-08-28) (generated)
## 2026-08-29 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 597 IOCs.
Refs: [reports/2026-08-29](reports/2026-08-29) (generated)
## 2026-08-30 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 630 IOCs.
Refs: [reports/2026-08-30](reports/2026-08-30) (generated)
## 2026-08-31 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 634 IOCs.
Refs: [reports/2026-08-31](reports/2026-08-31) (generated)
## 2026-09-01 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 640 IOCs.
Refs: [reports/2026-09-01](reports/2026-09-01) (generated)
## 2026-09-02 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 609 IOCs.
Refs: [reports/2026-09-02](reports/2026-09-02) (generated)
## 2026-09-03 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 649 IOCs.
Refs: [reports/2026-09-03](reports/2026-09-03) (generated)
## 2026-09-04 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 631 IOCs.
Refs: [reports/2026-09-04](reports/2026-09-04) (generated)
## 2026-09-05 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 649 IOCs.
Refs: [reports/2026-09-05](reports/2026-09-05) (generated)
## 2026-09-06 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 617 IOCs.
Refs: [reports/2026-09-06](reports/2026-09-06) (generated)
## 2026-09-07 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 646 IOCs.
Refs: [reports/2026-09-07](reports/2026-09-07) (generated)
## 2026-09-09 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 621 IOCs.
Refs: [reports/2026-09-09](reports/2026-09-09) (generated)
## 2026-09-10 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 592 IOCs.
Refs: [reports/2026-09-10](reports/2026-09-10) (generated)
## 2026-09-11 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 546 IOCs.
Refs: [reports/2026-09-11](reports/2026-09-11) (generated)
## 2026-09-12 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 585 IOCs.
Refs: [reports/2026-09-12](reports/2026-09-12) (generated)
## 2026-09-13 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 462 IOCs.
Refs: [reports/2026-09-13](reports/2026-09-13) (generated)
## 2026-09-14 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 594 IOCs.
Refs: [reports/2026-09-14](reports/2026-09-14) (generated)
## 2026-09-15 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 563 IOCs.
Refs: [reports/2026-09-15](reports/2026-09-15) (generated)
## 2026-09-16 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 630 IOCs.
Refs: [reports/2026-09-16](reports/2026-09-16) (generated)
## 2026-09-17 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 619 IOCs.
Refs: [reports/2026-09-17](reports/2026-09-17) (generated)
## 2026-09-18 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 652 IOCs.
Refs: [reports/2026-09-18](reports/2026-09-18) (generated)
## 2026-09-19 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 665 IOCs.
Refs: [reports/2026-09-19](reports/2026-09-19) (generated)
## 2026-09-20 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 648 IOCs.
Refs: [reports/2026-09-20](reports/2026-09-20) (generated)
## 2026-09-21 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 671 IOCs.
Refs: [reports/2026-09-21](reports/2026-09-21) (generated)
## 2026-09-22 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 656 IOCs.
Refs: [reports/2026-09-22](reports/2026-09-22) (generated)
## 2026-09-23 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 663 IOCs.
Refs: [reports/2026-09-23](reports/2026-09-23) (generated)
## 2026-09-24 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 615 IOCs.
Refs: [reports/2026-09-24](reports/2026-09-24) (generated)
## 2026-09-25 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 649 IOCs.
Refs: [reports/2026-09-25](reports/2026-09-25) (generated)
## 2026-09-26 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 654 IOCs.
Refs: [reports/2026-09-26](reports/2026-09-26) (generated)
## 2026-09-27 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 640 IOCs.
Refs: [reports/2026-09-27](reports/2026-09-27) (generated)
## 2026-09-28 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 638 IOCs.
Refs: [reports/2026-09-28](reports/2026-09-28) (generated)
## 2026-09-29 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 638 IOCs.
Refs: [reports/2026-09-29](reports/2026-09-29) (generated)
## 2026-09-30 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 658 IOCs.
Refs: [reports/2026-09-30](reports/2026-09-30) (generated)
## 2026-10-01 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 653 IOCs.
Refs: [reports/2026-10-01](reports/2026-10-01) (generated)
## 2026-10-02 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 405 IOCs.
Refs: [reports/2026-10-02](reports/2026-10-02) (generated)
## 2026-10-03 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 570 IOCs.
Refs: [reports/2026-10-03](reports/2026-10-03) (generated)
## 2026-10-04 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 684 IOCs.
Refs: [reports/2026-10-04](reports/2026-10-04) (generated)
## 2026-10-05 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 671 IOCs.
Refs: [reports/2026-10-05](reports/2026-10-05) (generated)
## 2026-10-06 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 670 IOCs.
Refs: [reports/2026-10-06](reports/2026-10-06) (generated)
## 2026-10-07 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 673 IOCs.
Refs: [reports/2026-10-07](reports/2026-10-07) (generated)
## 2026-10-08 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 670 IOCs.
Refs: [reports/2026-10-08](reports/2026-10-08) (generated)
## 2026-10-09 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 665 IOCs.
Refs: [reports/2026-10-09](reports/2026-10-09) (generated)
## 2026-10-10 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 666 IOCs.
Refs: [reports/2026-10-10](reports/2026-10-10) (generated)
## 2026-10-11 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 657 IOCs.
Refs: [reports/2026-10-11](reports/2026-10-11) (generated)
## 2026-10-12 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 668 IOCs.
Refs: [reports/2026-10-12](reports/2026-10-12) (generated)
## 2026-10-13 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 690 IOCs.
Refs: [reports/2026-10-13](reports/2026-10-13) (generated)
## 2026-10-14 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 668 IOCs.
Refs: [reports/2026-10-14](reports/2026-10-14) (generated)
## 2026-10-15 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 695 IOCs.
Refs: [reports/2026-10-15](reports/2026-10-15) (generated)
## 2026-10-16 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 686 IOCs.
Refs: [reports/2026-10-16](reports/2026-10-16) (generated)
## 2026-10-17 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 662 IOCs.
Refs: [reports/2026-10-17](reports/2026-10-17) (generated)
## 2026-10-18 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 679 IOCs.
Refs: [reports/2026-10-18](reports/2026-10-18) (generated)
## 2026-10-19 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 667 IOCs.
Refs: [reports/2026-10-19](reports/2026-10-19) (generated)
## 2026-10-20 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 640 IOCs.
Refs: [reports/2026-10-20](reports/2026-10-20) (generated)
## 2026-10-21 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 682 IOCs.
Refs: [reports/2026-10-21](reports/2026-10-21) (generated)
## 2026-10-22 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 696 IOCs.
Refs: [reports/2026-10-22](reports/2026-10-22) (generated)
## 2026-10-23 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 687 IOCs.
Refs: [reports/2026-10-23](reports/2026-10-23) (generated)
## 2026-10-24 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 667 IOCs.
Refs: [reports/2026-10-24](reports/2026-10-24) (generated)
## 2026-10-25 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 655 IOCs.
Refs: [reports/2026-10-25](reports/2026-10-25) (generated)
## 2026-10-26 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 694 IOCs.
Refs: [reports/2026-10-26](reports/2026-10-26) (generated)
## 2026-10-27 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 652 IOCs.
Refs: [reports/2026-10-27](reports/2026-10-27) (generated)
## 2026-10-28 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 677 IOCs.
Refs: [reports/2026-10-28](reports/2026-10-28) (generated)
## 2026-10-29 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 679 IOCs.
Refs: [reports/2026-10-29](reports/2026-10-29) (generated)
## 2026-10-30 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 668 IOCs.
Refs: [reports/2026-10-30](reports/2026-10-30) (generated)
## 2026-10-31 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 684 IOCs.
Refs: [reports/2026-10-31](reports/2026-10-31) (generated)
## 2026-11-01 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 684 IOCs.
Refs: [reports/2026-11-01](reports/2026-11-01) (generated)
## 2026-11-02 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 664 IOCs.
Refs: [reports/2026-11-02](reports/2026-11-02) (generated)
## 2026-11-03 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 643 IOCs.
Refs: [reports/2026-11-03](reports/2026-11-03) (generated)
## 2026-11-04 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 664 IOCs.
Refs: [reports/2026-11-04](reports/2026-11-04) (generated)
## 2026-11-05 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 673 IOCs.
Refs: [reports/2026-11-05](reports/2026-11-05) (generated)
## 2026-11-06 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 643 IOCs.
Refs: [reports/2026-11-06](reports/2026-11-06) (generated)
## 2026-11-07 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 662 IOCs.
Refs: [reports/2026-11-07](reports/2026-11-07) (generated)
## 2026-11-08 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 694 IOCs.
Refs: [reports/2026-11-08](reports/2026-11-08) (generated)
## 2026-11-09 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 689 IOCs.
Refs: [reports/2026-11-09](reports/2026-11-09) (generated)
## 2026-11-10 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 683 IOCs.
Refs: [reports/2026-11-10](reports/2026-11-10) (generated)
## 2026-11-11 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 694 IOCs.
Refs: [reports/2026-11-11](reports/2026-11-11) (generated)
## 2026-11-12 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 667 IOCs.
Refs: [reports/2026-11-12](reports/2026-11-12) (generated)
## 2026-11-13 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 679 IOCs.
Refs: [reports/2026-11-13](reports/2026-11-13) (generated)
## 2026-11-14 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 679 IOCs.
Refs: [reports/2026-11-14](reports/2026-11-14) (generated)
## 2026-11-15 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 674 IOCs.
Refs: [reports/2026-11-15](reports/2026-11-15) (generated)
## 2026-11-16 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 663 IOCs.
Refs: [reports/2026-11-16](reports/2026-11-16) (generated)
## 2026-11-17 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 673 IOCs.
Refs: [reports/2026-11-17](reports/2026-11-17) (generated)
## 2026-11-18 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 652 IOCs.
Refs: [reports/2026-11-18](reports/2026-11-18) (generated)
## 2026-11-19 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 650 IOCs.
Refs: [reports/2026-11-19](reports/2026-11-19) (generated)
## 2026-11-20 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 686 IOCs.
Refs: [reports/2026-11-20](reports/2026-11-20) (generated)
## 2026-11-21 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 662 IOCs.
Refs: [reports/2026-11-21](reports/2026-11-21) (generated)
## 2026-11-22 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 671 IOCs.
Refs: [reports/2026-11-22](reports/2026-11-22) (generated)
## 2026-11-23 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 649 IOCs.
Refs: [reports/2026-11-23](reports/2026-11-23) (generated)
## 2026-11-24 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 643 IOCs.
Refs: [reports/2026-11-24](reports/2026-11-24) (generated)
## 2026-11-25 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 658 IOCs.
Refs: [reports/2026-11-25](reports/2026-11-25) (generated)
## 2026-11-26 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 648 IOCs.
Refs: [reports/2026-11-26](reports/2026-11-26) (generated)
## 2026-11-27 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 676 IOCs.
Refs: [reports/2026-11-27](reports/2026-11-27) (generated)
## 2026-11-28 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 657 IOCs.
Refs: [reports/2026-11-28](reports/2026-11-28) (generated)
## 2026-11-29 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 687 IOCs.
Refs: [reports/2026-11-29](reports/2026-11-29) (generated)
## 2026-11-30 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 671 IOCs.
Refs: [reports/2026-11-30](reports/2026-11-30) (generated)
## 2026-12-01 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 677 IOCs.
Refs: [reports/2026-12-01](reports/2026-12-01) (generated)
## 2026-12-02 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 660 IOCs.
Refs: [reports/2026-12-02](reports/2026-12-02) (generated)
## 2026-12-04 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 670 IOCs.
Refs: [reports/2026-12-04](reports/2026-12-04) (generated)
## 2026-12-05 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 636 IOCs.
Refs: [reports/2026-12-05](reports/2026-12-05) (generated)
## 2026-12-06 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 661 IOCs.
Refs: [reports/2026-12-06](reports/2026-12-06) (generated)
## 2026-12-07 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 670 IOCs.
Refs: [reports/2026-12-07](reports/2026-12-07) (generated)
## 2026-12-08 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 657 IOCs.
Refs: [reports/2026-12-08](reports/2026-12-08) (generated)
## 2026-12-09 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 637 IOCs.
Refs: [reports/2026-12-09](reports/2026-12-09) (generated)
## 2026-12-10 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 680 IOCs.
Refs: [reports/2026-12-10](reports/2026-12-10) (generated)
## 2026-12-11 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 649 IOCs.
Refs: [reports/2026-12-11](reports/2026-12-11) (generated)
## 2026-12-12 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 638 IOCs.
Refs: [reports/2026-12-12](reports/2026-12-12) (generated)
## 2026-12-13 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 662 IOCs.
Refs: [reports/2026-12-13](reports/2026-12-13) (generated)
## 2026-12-14 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 657 IOCs.
Refs: [reports/2026-12-14](reports/2026-12-14) (generated)
## 2026-12-15 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 660 IOCs.
Refs: [reports/2026-12-15](reports/2026-12-15) (generated)
## 2026-12-16 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 652 IOCs.
Refs: [reports/2026-12-16](reports/2026-12-16) (generated)
## 2026-12-17 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 672 IOCs.
Refs: [reports/2026-12-17](reports/2026-12-17) (generated)
## 2026-12-18 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 675 IOCs.
Refs: [reports/2026-12-18](reports/2026-12-18) (generated)
## 2026-12-19 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 691 IOCs.
Refs: [reports/2026-12-19](reports/2026-12-19) (generated)
## 2026-12-20 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 663 IOCs.
Refs: [reports/2026-12-20](reports/2026-12-20) (generated)
## 2026-12-21 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 677 IOCs.
Refs: [reports/2026-12-21](reports/2026-12-21) (generated)
## 2026-12-22 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 650 IOCs.
Refs: [reports/2026-12-22](reports/2026-12-22) (generated)
## 2026-12-23 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 669 IOCs.
Refs: [reports/2026-12-23](reports/2026-12-23) (generated)
## 2026-12-24 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 672 IOCs.
Refs: [reports/2026-12-24](reports/2026-12-24) (generated)
## 2026-12-25 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 661 IOCs.
Refs: [reports/2026-12-25](reports/2026-12-25) (generated)
## 2026-12-26 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 663 IOCs.
Refs: [reports/2026-12-26](reports/2026-12-26) (generated)
## 2026-12-27 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 662 IOCs.
Refs: [reports/2026-12-27](reports/2026-12-27) (generated)
## 2026-12-28 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 626 IOCs.
Refs: [reports/2026-12-28](reports/2026-12-28) (generated)
## 2026-12-29 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 648 IOCs.
Refs: [reports/2026-12-29](reports/2026-12-29) (generated)
## 2026-12-30 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 634 IOCs.
Refs: [reports/2026-12-30](reports/2026-12-30) (generated)
## 2026-12-31 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 651 IOCs.
Refs: [reports/2026-12-31](reports/2026-12-31) (generated)
## 2027-01-01 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 626 IOCs.
Refs: [reports/2027-01-01](reports/2027-01-01) (generated)
## 2027-01-02 · MalwareBazaar IOC report · #analysis #ops
What: Generated metadata-only MalwareBazaar report with 100 samples and 653 IOCs.
Refs: [reports/2027-01-02](reports/2027-01-02) (generated)
