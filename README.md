# Detection-as-Code Pipeline (Sigma -> Multi-SIEM + Chainsaw CI)

[![Detections CI](https://github.com/aydineymen22/detection-as-code/actions/workflows/ci.yml/badge.svg)](https://github.com/aydineymen22/detection-as-code/actions/workflows/ci.yml)

A vendor-neutral **Detection-as-Code** repository where Windows Sysmon detections are authored once in **Sigma**, schema-validated with `sigma-cli`, unit-tested offline against true-positive and benign telemetry using **Chainsaw** + `pytest`, compiled into production SIEM queries (**Elastic Lucene**, **Elastic EQL**, **Splunk SPL**), and mapped to a **MITRE ATT&CK Navigator** coverage layer on every push.

```text
write Sigma rule (rules/)
  -> schema & ATT&CK tag lint (sigma check)
  -> offline unit tests: true positive fires, benign stays silent (Chainsaw + pytest)
  -> multi-SIEM compilation (Elastic Lucene / Elastic EQL / Splunk SPL)
  -> ATT&CK Navigator layer generation (coverage.layer.json)
  -> GitHub Actions CI gates every push & PR
```

---

## Detection Catalog

| Rule | MITRE ATT&CK | Logsource | Severity | File |
| :--- | :--- | :--- | :--- | :--- |
| Encoded PowerShell Command Execution | `T1059.001` | `windows/process_creation` | High | [encoded_powershell.yml](rules/execution/encoded_powershell.yml) |
| Suspicious Privilege and Account Discovery Commands | `T1033`, `T1087.001`, `T1069.002` | `windows/process_creation` | Medium | [priv_recon.yml](rules/discovery/priv_recon.yml) |
| Suspicious Process Access to LSASS Memory | `T1003.001` | `windows/process_access` | High | [lsass_access.yml](rules/credential_access/lsass_access.yml) |
| PowerShell Initiated External Network Connection | `T1071.001`, `T1059.001` | `windows/network_connection` | Medium | [powershell_network.yml](rules/command_and_control/powershell_network.yml) |

---

## Multi-SIEM Conversion Examples

Every rule in `rules/` is compiled automatically in CI with `sigma-cli` (`pySigma 2.x`). Example output for `rules/execution/encoded_powershell.yml`:

### Elastic Security — Lucene (`sigma convert -t lucene -p ecs_windows`)
```lucene
(process.executable:(*\\powershell.exe OR *\\pwsh.exe)) AND (process.command_line:(*\ \-enc\ * OR *\ \-e\ * OR *\ \-EncodedCommand\ * OR *FromBase64String*))
```

### Elastic Security — EQL (`sigma convert -t eql -p ecs_windows`)
```eql
any where (process.executable like~ ("*\\powershell.exe", "*\\pwsh.exe")) and (process.command_line like~ ("* -enc *", "* -e *", "* -EncodedCommand *", "*FromBase64String*"))
```

### Splunk — SPL (`sigma convert -t splunk -p splunk_windows`)
```spl
(Image IN ("*\\powershell.exe", "*\\pwsh.exe")) (CommandLine IN ("* -enc *", "* -e *", "* -EncodedCommand *", "*FromBase64String*"))
```

### Other SIEMs (Microsoft Sentinel, Google SecOps, Wazuh)
> **Real-world pySigma note:** Under `pySigma 2.5+`, the official `elasticsearch` and `splunk` backends work out of the box, while community plugins such as `pySigma-backend-kusto` and `pySigma-backend-secops` are still migrating to pySigma 2.x APIs, and **Wazuh** has no first-party pySigma backend. In production, Sigma remains the vendor-neutral source of truth, and rules without a supported backend are translated cleanly into the target SIEM's native syntax:

- **Microsoft Sentinel / Defender (KQL):**
  ```kql
  DeviceProcessEvents
  | where FileName in~ ("powershell.exe", "pwsh.exe")
  | where ProcessCommandLine has_any (" -enc ", " -e ", " -EncodedCommand ", "FromBase64String")
  ```
- **Google SecOps (YARA-L 2.0 / UDM):**
  ```yaral
  rule encoded_powershell_execution {
    meta:
      description = "Detects PowerShell launched with encoded or Base64 arguments"
      severity = "High"
    events:
      $p.metadata.event_type = "PROCESS_LAUNCH"
      re.regex($p.target.process.file.full_path, `\\(powershell|pwsh)\.exe$`) nocase
      re.regex($p.target.process.command_line, `(\s-enc\s|\s-e\s|\s-EncodedCommand\s|FromBase64String)`) nocase
    condition:
      $p
  }
  ```
- **Wazuh:** Hand-ported XML rules live in my companion lab repo, [Detection-Engineering-Lab](https://github.com/aydineymen22/Detection-Engineering-Lab).

---

## Automated Testing (Chainsaw + pytest)

Instead of requiring a live SIEM cluster to verify rule logic, `tests/test_rules.py` runs **Chainsaw** directly against Sysmon test fixtures:
- **True positive fixtures** (`tests/fixtures/*.json`) verify each rule triggers on realistic malicious Sysmon Event IDs (`1`, `3`, `10`).
- **Benign fixture** (`tests/fixtures/benign.json`) exercises edge cases (normal PowerShell scripts, plain `whoami.exe`, `svchost.exe` accessing `lsass.exe`, PowerShell connecting to `127.0.0.1`) to ensure **zero false positives**.
- **EVTX support:** Official Chainsaw EVTX mappings (`mappings/sigma-event-logs-all.yml`) are included so the same `hunt()` helper also works directly on exported `.evtx` files.

### Run Locally
```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# Linux / macOS:      source .venv/bin/activate

pip install -r requirements.txt
sigma plugin install elasticsearch splunk

# 1. Validate Sigma schema & ATT&CK tags
sigma check rules/

# 2. Convert to Elastic / Splunk
sigma convert -t lucene -p ecs_windows rules/
sigma convert -t eql -p ecs_windows rules/
sigma convert -t splunk -p splunk_windows rules/

# 3. Run Chainsaw unit tests (requires chainsaw on PATH or in tools/chainsaw/)
pytest -v

# 4. Build ATT&CK Navigator coverage layer
python tools/gen_coverage_layer.py
```

---

## MITRE ATT&CK Coverage

Running `python tools/gen_coverage_layer.py` parses all `attack.t*` tags across `rules/` and emits `coverage.layer.json` (Navigator v4.5 / ATT&CK v15).
1. Open [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).
2. Choose **Open Existing Layer** -> **Upload from local** -> select `coverage.layer.json`.
3. Every covered technique is highlighted with its rule count and titles; unhighlighted tactics immediately show the detection backlog.

---

## How to Add a Rule

1. Create `rules/<tactic>/<rule_name>.yml` with a fresh UUID v4 (`id`), valid `attack.<tactic>` (hyphens, not underscores) and `attack.tXXXX` tags, and clear `falsepositives`.
2. Run `sigma check rules/` and fix any warnings or errors.
3. Add a true-positive Sysmon fixture in `tests/fixtures/`, register it in `tests/test_rules.py`, and add a near-miss benign event to `tests/fixtures/benign.json`.
4. Run `pytest -v` and confirm all tests pass.
5. Open a pull request — GitHub Actions (`Detections CI`) will gate the merge on validation, multi-SIEM conversion, unit tests, and ATT&CK layer generation.
