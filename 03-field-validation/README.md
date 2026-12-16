# 03 Field Validation and Correlation

## Objective

Validate the availability and completeness of process creation telemetry fields required for reliable detection engineering and security investigations.

## Validation Scope

| Component | Configuration |
|---|---|
| Endpoint | WIN-SOC |
| SIEM | Splunk Enterprise |
| Index | windows |
| Windows Security Event | 4688 |
| Sysmon Event | 1 |
| Canary Identifier | SOC_TELEMETRY_CANARY_002 |

## 1. Required Field Validation

Process creation telemetry must contain sufficient execution context to support reliable detection and investigation.

| Required Field | Investigation Purpose |
|---|---|
| Image | Identify the executed process |
| ParentImage | Identify the originating process |
| CommandLine | Establish execution context |
| Host | Identify the originating endpoint |
| EventCode | Identify the recorded activity |
| Timestamp | Establish event chronology |

The field names used for Sysmon and Windows Security may differ depending on event extraction and source configuration.

## 2. Sysmon Field Inspection

The following SPL query retrieves the controlled Sysmon process creation event and displays the required execution fields.

```spl
index=windows host=WIN-SOC EventCode=1
"SOC_TELEMETRY_CANARY_002"
| table _time host Image ParentImage CommandLine
```

![Sysmon field validation](evidence/01_sysmon_field_validation.webp)

**Figure 1:** Sysmon process creation telemetry containing the required execution context.

## 3. Observed Field Values

| Field | Observed Value |
|---|---|
| Image | C:\Windows\System32\cmd.exe |
| ParentImage | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| CommandLine | "C:\WINDOWS\system32\cmd.exe" /c echo SOC_TELEMETRY_CANARY_002 |

The observed values were consistent with the expected controlled process execution.

## 4. Process Relationship Validation

The observed parent and child process relationship established the execution context of the controlled canary.

```mermaid
flowchart TD
    A[powershell.exe] --> B[cmd.exe]
    B --> C[SOC_TELEMETRY_CANARY_002]
```

PowerShell was identified as the parent process and Command Prompt as the child process.

The command line contained the unique canary identifier, allowing the execution to be distinguished from unrelated process creation activity.

## 5. Field Completeness Gate

The following SPL logic evaluates whether the required Sysmon execution fields are populated.

```spl
index=windows host=WIN-SOC EventCode=1
"SOC_TELEMETRY_CANARY_002"
| eval readiness=if(
    isnotnull(Image)
    AND isnotnull(ParentImage)
    AND isnotnull(CommandLine),
    "PASS",
    "SOFT FAIL")
| table _time Image ParentImage CommandLine readiness
```

![Field completeness gate](evidence/02_field_completeness_gate.webp)

**Figure 2:** Required Sysmon execution fields populated with a PASS readiness classification.

## 6. Field Validation Results

| Required Field | Availability | Observed Result |
|---|---|---|
| Image | Available | PASS |
| ParentImage | Available | PASS |
| CommandLine | Available | PASS |

All three required Sysmon execution fields were populated and consistent with the controlled activity.

The automated gate evaluates field presence. Semantic correctness was assessed separately by comparing the observed values with the expected execution behavior.

## 7. Cross Source Event Correlation

The controlled canary was retrieved across Windows Security and Sysmon to establish whether both telemetry sources recorded the same activity.

```spl
index=windows host=WIN-SOC
(EventCode=4688 OR EventCode=1)
"SOC_TELEMETRY_CANARY_002"
| table _time host source EventCode
```

## Correlation Results

| Attribute | Windows Security | Sysmon |
|---|---|---|
| Event ID | 4688 | 1 |
| Endpoint | WIN-SOC | WIN-SOC |
| Event Timestamp | 11:59:41.871 | 11:59:41.906 |
| Canary Match | Confirmed | Confirmed |

The recorded event timestamps differed by 35 milliseconds.

The matching endpoint, unique canary identifier and closely aligned timestamps supported correlation of the two process creation events.

## Verified Outcome

* Sysmon recorded the expected process image.
* The expected parent process was identified.
* The command line contained the controlled canary identifier.
* All three required Sysmon execution fields were populated.
* The field completeness gate returned PASS.
* Windows Security and Sysmon recorded the controlled activity.
* Cross source correlation was supported by the endpoint, canary identifier and event timestamps.

## Security Significance

Process creation telemetry provides essential context for investigating suspicious execution.

The process image identifies what executed, the parent process establishes its execution relationship and the command line provides additional context about the activity.

Missing or inaccurate fields can reduce investigation visibility and prevent detection logic from identifying relevant behavior.

Field validation establishes whether the underlying telemetry can support the intended detection logic.

## Evidence Gaps and Limitations

* Field validation was limited to a controlled process creation scenario.
* The automated completeness gate checks field presence rather than semantic correctness.
* Equivalent field completeness across Windows Security Event ID 4688 is not established by the Sysmon readiness gate.
* Cross source correlation was supported by the canary identifier and timestamps rather than an independently validated process identifier mapping.
* Broader process execution patterns were not assessed.
* Production detection coverage remains unverified.

## Final Assessment

**PASS**

The observed Sysmon process creation event contained the required execution fields and satisfied the demonstrated field completeness gate.

Both expected telemetry sources recorded the controlled activity.

Proceed to detection readiness and controlled failure validation.

## Navigation

[Previous Section: Telemetry Baseline and Contract](../02-telemetry-baseline/README.md)

[Next Section: Detection Readiness](../04-detection-readiness/README.md)

[Return to Project Overview](../README.md)
