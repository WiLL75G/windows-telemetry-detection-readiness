# 02 Telemetry Baseline and Contract

## Objective

Establish a verified Windows process creation telemetry baseline and define the minimum telemetry requirements for reliable detection and investigation.

## Validation Scope

| Component | Configuration |
|---|---|
| Endpoint | WIN-SOC |
| SIEM | Splunk Enterprise |
| Index | windows |
| Activity | Controlled process creation |
| Canary Identifier | SOC_TELEMETRY_CANARY_002 |

## 1. Expected Telemetry

Before evaluating detection readiness, the expected telemetry sources and required execution context were defined.

| Source | Event ID | Expected Activity |
|---|---:|---|
| Windows Security | 4688 | Process creation |
| Sysmon Operational | 1 | Detailed process creation |

Both telemetry sources were expected to record the controlled process execution.

## 2. Telemetry Contract

The telemetry contract establishes the minimum information required to support reliable process creation detection and investigation.

| Requirement | Purpose |
|---|---|
| Host | Identify the originating endpoint |
| Event ID | Identify the recorded activity |
| Source | Identify the telemetry provider |
| Event Timestamp | Establish activity chronology |
| Process Image | Identify the executed process |
| Parent Process | Establish process relationships |
| Command Line | Understand execution context |
| Index Timestamp | Assess ingestion latency |

Field names and availability may differ between Windows Security and Sysmon.

## 3. Controlled Canary Activity

A unique canary identifier was used to distinguish the controlled process execution from unrelated Windows activity.

```powershell
cmd.exe /c echo SOC_TELEMETRY_CANARY_002
```

The expected behavior was the execution of Command Prompt from PowerShell with the unique canary identifier recorded in the command line.

| Component | Expected Value |
|---|---|
| Parent Process | powershell.exe |
| Child Process | cmd.exe |
| Command Line | SOC_TELEMETRY_CANARY_002 |
| Windows Security Event | 4688 |
| Sysmon Event | 1 |

## 4. Baseline Telemetry Search

The following SPL query was used to identify both expected telemetry sources associated with the controlled canary.

```spl
index=windows host=WIN-SOC
(EventCode=4688 OR EventCode=1)
"SOC_TELEMETRY_CANARY_002"
| stats count by source EventCode
```

![Baseline telemetry validation](evidence/01_baseline_telemetry_validation.webp)

**Figure 1:** Windows Security and Sysmon process creation events associated with the controlled canary.

## 5. Verified Baseline Results

| Telemetry Source | Event ID | Event Count | Status |
|---|---:|---:|---|
| Windows Security | 4688 | 1 | PASS |
| Sysmon Operational | 1 | 1 | PASS |

Both expected telemetry sources recorded the controlled process execution.

The baseline established source availability before detailed field validation and detection testing.

## 6. Observed Process Execution

The Sysmon process creation event recorded the following execution context.

| Field | Observed Value |
|---|---|
| Image | C:\Windows\System32\cmd.exe |
| ParentImage | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| CommandLine | "C:\WINDOWS\system32\cmd.exe" /c echo SOC_TELEMETRY_CANARY_002 |

![Controlled process creation telemetry](evidence/02_controlled_process_creation.webp)

**Figure 2:** Observed Sysmon process creation telemetry containing the process image, parent process and command line.

## 7. Readiness Classification

| Classification | Condition |
|---|---|
| PASS | Applicable telemetry requirements are satisfied |
| SOFT FAIL | Telemetry is available but required fields are missing or invalid |
| HARD FAIL | A required telemetry source is unavailable within the defined validation window |

Source availability, field completeness and detection effectiveness are evaluated independently.

## Verified Outcome

* Both required process creation telemetry sources were available.
* Windows Security Event ID 4688 recorded the controlled activity.
* Sysmon Event ID 1 recorded the controlled activity.
* The unique canary identifier supported targeted telemetry retrieval.
* The Sysmon event contained the expected process image, parent process and command line.
* A baseline was established for subsequent detection readiness testing.

## Security Significance

The presence of telemetry does not automatically establish detection readiness.

Reliable process creation detection requires sufficient execution context, accurate process relationships and timely telemetry delivery.

Establishing a telemetry contract provides measurable requirements against which detection coverage and simulated failures can be evaluated.

## Evidence Gaps and Limitations

* The baseline represents a single controlled process creation scenario.
* Broader Windows activity patterns were not evaluated.
* Complete field validation across both telemetry sources is addressed separately.
* Sustained telemetry availability was not measured.
* Production detection coverage cannot be established from a single controlled canary.

## Final Assessment

**PASS**

Both expected telemetry sources recorded the controlled activity and established a baseline for subsequent field validation and detection readiness testing.

## Navigation

[Previous Section: Lab Architecture and Environment](../01-lab-environment/README.md)

[Next Section: Field Validation and Correlation](../03-field-validation/README.md)

[Return to Project Overview](../README.md)
