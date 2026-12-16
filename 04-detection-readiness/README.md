# 04 Detection Readiness

## Objective

Evaluate how missing process creation fields and unavailable telemetry sources affect detection readiness, investigation visibility and detection reliability.

## Validation Scope

| Component | Configuration |
|---|---|
| Endpoint | WIN-SOC |
| SIEM | Splunk Enterprise |
| Index | windows |
| Windows Security Event | 4688 |
| Sysmon Event | 1 |
| Canary Identifier | SOC_TELEMETRY_CANARY_002 |
| Failure Method | Controlled search time simulation |

## 1. Readiness Classification

| Classification | Condition |
|---|---|
| PASS | Expected telemetry and required fields are available |
| SOFT FAIL | Telemetry is available but required fields are missing |
| HARD FAIL | An expected telemetry source is unavailable within the defined validation scope |

Field completeness and source availability are evaluated separately from ingestion latency.

## 2. Baseline Detection Validation

The following detection identifies the controlled command execution using the process image, parent process and command line.

```spl
index=windows host=WIN-SOC EventCode=1
"SOC_TELEMETRY_CANARY_002"
| search ParentImage="*powershell.exe"
    Image="*cmd.exe"
    CommandLine="*SOC_TELEMETRY_CANARY_002*"
| table _time host Image ParentImage CommandLine
```

**Observed Result:** One matching process creation event.

The baseline established that the required telemetry supported the intended detection logic.

![Baseline detection validation](evidence/01_baseline_detection_validation.webp)

## 3. Missing Parent Process Simulation

The ParentImage field was excluded at search time to evaluate the effect of missing parent process context.

```spl
index=windows host=WIN-SOC EventCode=1
"SOC_TELEMETRY_CANARY_002"
| fields - ParentImage
| eval readiness=if(
    isnotnull(Image)
    AND isnotnull(ParentImage)
    AND isnotnull(CommandLine),
    "PASS",
    "SOFT FAIL")
| table Image ParentImage CommandLine readiness
```

### Observed Result

| Attribute | Result |
|---|---|
| Process Image | Available |
| Parent Process | Missing |
| Command Line | Available |
| Readiness | SOFT FAIL |

![Missing parent process validation](evidence/02_missing_parent_process.webp)

### Investigation Impact

The executed process remained visible, but its originating process could not be established using the remaining fields.

Detections dependent on parent and child process relationships may fail when the required parent process field is unavailable.

## 4. Missing Command Line Simulation

The CommandLine field was excluded to evaluate the effect of missing execution context.

```spl
index=windows host=WIN-SOC EventCode=1
"SOC_TELEMETRY_CANARY_002"
| fields - CommandLine
| eval readiness=if(
    isnotnull(Image)
    AND isnotnull(ParentImage)
    AND isnotnull(CommandLine),
    "PASS",
    "SOFT FAIL")
| table Image ParentImage CommandLine readiness
```

### Observed Result

| Attribute | Result |
|---|---|
| Process Image | Available |
| Parent Process | Available |
| Command Line | Missing |
| Readiness | SOFT FAIL |

![Missing command line validation](evidence/03_missing_command_line.webp)

## 5. Detection Failure Validation

The original detection logic was evaluated after excluding the CommandLine field.

```spl
index=windows host=WIN-SOC EventCode=1
"SOC_TELEMETRY_CANARY_002"
| fields - CommandLine
| search ParentImage="*powershell.exe"
    Image="*cmd.exe"
    CommandLine="*SOC_TELEMETRY_CANARY_002*"
```

**Observed Result:** Zero matching events.

![Detection failure validation](evidence/04_detection_failure.webp)

The underlying process creation event remained indexed, but the detection failed to match because a required field was unavailable to the search.

This demonstrated a detection blind spot caused by missing execution context rather than the absence of the original activity.

## 6. Field Recovery Validation

The simulated field exclusions were removed and the original detection logic was evaluated again.

### Recovery Results

| Validation | Result |
|---|---|
| Process Image | Available |
| Parent Process | Available |
| Command Line | Available |
| Detection Matches | 1 |
| Field Readiness | PASS |

![Field recovery validation](evidence/05_field_recovery.webp)

The original detection match was recovered without modifying the indexed telemetry or endpoint logging configuration.

## 7. Telemetry Source Availability Baseline

Both expected process creation sources were evaluated before simulating source unavailability.

```spl
index=windows host=WIN-SOC
(EventCode=4688 OR EventCode=1)
"SOC_TELEMETRY_CANARY_002"
| stats count by source EventCode
```

### Observed Result

| Telemetry Source | Event ID | Count |
|---|---|---|
| Windows Security | 4688 | 1 |
| Sysmon | 1 | 1 |

Both expected sources recorded the controlled activity.

![Source availability baseline](evidence/06_source_availability_baseline.webp)

## 8. Missing Sysmon Source Simulation

Sysmon events were excluded at search time while Windows Security telemetry remained available.

```spl
index=windows host=WIN-SOC
(EventCode=4688 OR EventCode=1)
"SOC_TELEMETRY_CANARY_002"
| where EventCode!=1
| stats count(eval(EventCode=4688)) AS Security_4688
    count(eval(EventCode=1)) AS Sysmon_1
| eval readiness=if(
    Security_4688>0 AND Sysmon_1>0,
    "PASS",
    "HARD FAIL")
| table Security_4688 Sysmon_1 readiness
```

### Observed Result

| Attribute | Result |
|---|---|
| Windows Security Events | 1 |
| Sysmon Events | 0 |
| Expected Sources Available | 1 of 2 |
| Readiness | HARD FAIL |

![Missing Sysmon source](evidence/07_missing_sysmon_source.webp)

### Investigation Impact

Windows Security continued to provide process creation visibility within the simulated result set.

However, Sysmon specific context was no longer available, including process GUID relationships and any configured hash telemetry.

## 9. Missing Windows Security Source Simulation

Windows Security process creation events were excluded while Sysmon telemetry remained available.

```spl
index=windows host=WIN-SOC
(EventCode=4688 OR EventCode=1)
"SOC_TELEMETRY_CANARY_002"
| where EventCode!=4688
| stats count(eval(EventCode=4688)) AS Security_4688
    count(eval(EventCode=1)) AS Sysmon_1
| eval readiness=if(
    Security_4688>0 AND Sysmon_1>0,
    "PASS",
    "HARD FAIL")
| table Security_4688 Sysmon_1 readiness
```

### Observed Result

| Attribute | Result |
|---|---|
| Windows Security Events | 0 |
| Sysmon Events | 1 |
| Expected Sources Available | 1 of 2 |
| Readiness | HARD FAIL |

![Missing Windows Security source](evidence/08_missing_security_source.webp)

### Investigation Impact

Sysmon process creation visibility remained available, but independent Windows Security corroboration was absent from the simulated result set.

## 10. Source Recovery Validation

The simulated source exclusions were removed and both expected sources were evaluated again.

```spl
index=windows host=WIN-SOC
(EventCode=4688 OR EventCode=1)
"SOC_TELEMETRY_CANARY_002"
| stats count(eval(EventCode=4688)) AS Security_4688
    count(eval(EventCode=1)) AS Sysmon_1
| eval readiness=if(
    Security_4688>0 AND Sysmon_1>0,
    "PASS",
    "HARD FAIL")
| table Security_4688 Sysmon_1 readiness
```

### Observed Result

| Attribute | Result |
|---|---|
| Windows Security Events | 1 |
| Sysmon Events | 1 |
| Expected Sources Available | 2 of 2 |
| Readiness | PASS |

![Source recovery validation](evidence/09_source_recovery.webp)

## 11. Detection Readiness Matrix

| Validation Scenario | Observed Outcome | Readiness |
|---|---|---|
| Required Sysmon fields available | Detection supported | PASS |
| ParentImage excluded | Parent context unavailable | SOFT FAIL |
| CommandLine excluded | Execution context unavailable | SOFT FAIL |
| Detection with CommandLine excluded | Zero matches | SOFT FAIL |
| Required fields restored | One detection match | PASS |
| Both expected sources available | Two sources visible | PASS |
| Sysmon excluded | One expected source missing | HARD FAIL |
| Windows Security excluded | One expected source missing | HARD FAIL |
| Source exclusions removed | Both sources visible | PASS |

## 12. Detection Coverage Debt

| Dependency | Identified Risk | Recommended Control |
|---|---|---|
| ParentImage | Loss of process relationship visibility | Required field validation |
| CommandLine | Detection failure despite recorded activity | Field completeness monitoring |
| Sysmon Event 1 | Loss of complementary process context | Source availability monitoring |
| Security Event 4688 | Loss of independent process creation evidence | Source availability monitoring |
| Ingestion Timeliness | Delayed detection and investigation | Latency threshold monitoring |

These controls represent recommended operational improvements rather than deployed production monitoring capabilities.

## Verified Outcome

* The baseline detection returned one matching event.
* Missing parent process context produced a SOFT FAIL.
* Missing command line context produced a SOFT FAIL.
* Removing the command line caused the detection to return zero matches.
* Removing the simulated field exclusions recovered the detection match.
* Excluding either expected telemetry source produced a HARD FAIL.
* Removing the source exclusions restored the expected source availability.
* The exercise demonstrated the distinction between telemetry availability, field completeness and detection effectiveness.

## Security Significance

A detection returning zero results does not necessarily establish that suspicious activity did not occur.

The underlying activity may have been recorded while required fields or telemetry sources were unavailable to the detection logic.

Detection readiness therefore requires validation of the telemetry dependencies supporting each detection.

This is particularly relevant to SOC investigations and detection engineering environments where incomplete telemetry can create false confidence in security monitoring coverage.

## Evidence Gaps and Limitations

* Field failures were simulated using search time field exclusions.
* Source failures were simulated using search time event exclusions.
* No endpoint logging service or forwarding service was deliberately interrupted.
* No indexed events were deleted or modified.
* Recovery demonstrates removal of simulated exclusions rather than recovery from an actual collection outage.
* Source availability was evaluated for one controlled canary rather than continuous operational monitoring.
* The source availability gate does not independently establish ingestion timeliness.
* The field completeness gate checks field presence rather than all possible semantic errors.
* Detection performance across broader execution patterns remains unverified.
* Production detection effectiveness and operational recovery times were not established.

## Final Assessment

**PASS WITH DOCUMENTED LIMITATIONS**

The controlled exercise successfully demonstrated how missing required fields and excluded telemetry sources affect detection readiness.

The expected SOFT FAIL and HARD FAIL classifications were observed during the simulated failure scenarios.

Removing the simulated exclusions restored the original field completeness, detection match and source availability.

Proceed to ingestion latency and SLA failure validation.

## Navigation

[Previous Section: Field Validation and Correlation](../03-field-validation/README.md)

[Next Section: Ingestion Latency](../05-ingestion-latency/README.md)

[Return to Project Overview](../README.md)
