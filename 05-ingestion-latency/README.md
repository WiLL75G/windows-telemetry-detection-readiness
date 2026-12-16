# 05 Ingestion Latency and SLA Validation

## Objective

Measure process creation telemetry ingestion latency, evaluate compliance with a defined laboratory SLA threshold and validate readiness classifications under simulated ingestion delays and source timeouts.

## Validation Scope

| Component | Configuration |
|---|---|
| Endpoint | WIN-SOC |
| SIEM | Splunk Enterprise |
| Index | windows |
| Windows Security Event | 4688 |
| Sysmon Event | 1 |
| Canary Identifier | SOC_TELEMETRY_CANARY_002 |
| SLA Threshold | 5 seconds |
| Failure Method | Controlled search time simulation |

The five second threshold was established for laboratory validation and does not represent a contractual customer SLA.

## 1. Baseline Ingestion Latency

Ingestion latency was calculated using the difference between the recorded event timestamp and the Splunk indexing timestamp.

```spl
index=windows host=WIN-SOC
(EventCode=4688 OR EventCode=1)
"SOC_TELEMETRY_CANARY_002"
| eval latency_seconds=round(_indextime-_time,3)
| table source EventCode _time _indextime latency_seconds
```

![Baseline ingestion latency](evidence/01_baseline_ingestion_latency.webp)

### Observed Results

| Telemetry Source | Event ID | Ingestion Latency |
|---|---|---|
| Windows Security | 4688 | 1.129 seconds |
| Sysmon | 1 | 1.094 seconds |

Both telemetry sources demonstrated ingestion latency below the defined five second threshold.

The calculated values represent estimated event to index latency rather than independently measured network transport delay.

## 2. SLA Threshold Definition

A five second ingestion threshold was introduced to establish a measurable laboratory readiness requirement.

```spl
index=windows host=WIN-SOC
(EventCode=4688 OR EventCode=1)
"SOC_TELEMETRY_CANARY_002"
| eval latency_seconds=round(_indextime-_time,3)
| eval sla_threshold=5
| table source EventCode latency_seconds sla_threshold
```

![SLA threshold definition](evidence/02_sla_threshold_definition.webp)

### Threshold Requirements

| Condition | Requirement |
|---|---|
| Acceptable Latency | Zero to five seconds |
| SLA Breach | Greater than five seconds |
| Timestamp Anomaly | Negative calculated latency |
| Unknown | Latency cannot be calculated |

## 3. SLA Readiness Gate

A conditional readiness gate was implemented to classify ingestion latency against the defined threshold.

```spl
index=windows host=WIN-SOC
(EventCode=4688 OR EventCode=1)
"SOC_TELEMETRY_CANARY_002"
| eval latency_seconds=round(_indextime-_time,3)
| eval sla_threshold=5
| eval readiness=case(
    isnull(latency_seconds),"UNKNOWN",
    latency_seconds<0,"TIMESTAMP ANOMALY",
    latency_seconds<=sla_threshold,"PASS",
    latency_seconds>sla_threshold,"SLA BREACH")
| table source EventCode latency_seconds sla_threshold readiness
```

![SLA readiness gate](evidence/03_sla_readiness_gate.webp)

### Observed Results

| Telemetry Source | Latency | Threshold | Readiness |
|---|---|---|---|
| Windows Security | 1.129s | 5s | PASS |
| Sysmon | 1.094s | 5s | PASS |

Both expected telemetry sources satisfied the laboratory ingestion threshold.

## 4. Simulated SLA Breach

An additional ten seconds was applied to the calculated ingestion latency to evaluate the readiness gate under simulated delayed ingestion.

```spl
index=windows host=WIN-SOC
(EventCode=4688 OR EventCode=1)
"SOC_TELEMETRY_CANARY_002"
| eval latency_seconds=round(_indextime-_time,3)
| eval simulated_latency_seconds=latency_seconds+10
| eval sla_threshold=5
| eval readiness=case(
    isnull(simulated_latency_seconds),"UNKNOWN",
    simulated_latency_seconds<0,"TIMESTAMP ANOMALY",
    simulated_latency_seconds<=sla_threshold,"PASS",
    simulated_latency_seconds>sla_threshold,"SLA BREACH")
| table source EventCode latency_seconds simulated_latency_seconds sla_threshold readiness
```

![Simulated SLA breach](evidence/04_simulated_sla_breach.webp)

### Observed Results

| Telemetry Source | Original Latency | Simulated Latency | Readiness |
|---|---|---|---|
| Windows Security | 1.129s | 11.129s | SLA BREACH |
| Sysmon | 1.094s | 11.094s | SLA BREACH |

The readiness gate correctly classified both simulated latency values as SLA breaches.

No actual forwarding delay was introduced, and the original indexed telemetry remained unchanged.

## 5. Missing Source Timeout Validation

Sysmon telemetry was excluded at search time to evaluate timeout classification when an expected source was absent from the result set.

```spl
index=windows host=WIN-SOC
(EventCode=4688 OR EventCode=1)
"SOC_TELEMETRY_CANARY_002"
| where EventCode!=1
| stats count(eval(EventCode=4688)) AS Security_4688
    count(eval(EventCode=1)) AS Sysmon_1
    min(_time) AS reference_time
| eval elapsed_seconds=round(now()-reference_time,3)
| eval sla_threshold=5
| eval readiness=case(
    Security_4688>0 AND Sysmon_1>0,"PASS",
    isnull(reference_time),"UNKNOWN",
    elapsed_seconds>=sla_threshold,"TIMEOUT",
    true(),"WAITING")
| table Security_4688 Sysmon_1 elapsed_seconds sla_threshold readiness
```

![Missing source timeout validation](evidence/05_missing_source_timeout.webp)

### Observed Results

| Attribute | Result |
|---|---|
| Windows Security Events | 1 |
| Sysmon Events | 0 |
| Elapsed Time | 45607.129 seconds |
| SLA Threshold | 5 seconds |
| Readiness | TIMEOUT |

The timeout gate classified the simulated missing source as TIMEOUT because the elapsed time exceeded the defined threshold.

The elapsed time represents the age of the historical reference event at search execution. It does not represent measured ingestion latency or the duration of an actual telemetry outage.

## 6. Recovery Validation

The simulated latency adjustment and source exclusion were removed.

The original ingestion latency readiness gate was evaluated again.

```spl
index=windows host=WIN-SOC
(EventCode=4688 OR EventCode=1)
"SOC_TELEMETRY_CANARY_002"
| eval latency_seconds=round(_indextime-_time,3)
| eval sla_threshold=5
| eval readiness=case(
    isnull(latency_seconds),"UNKNOWN",
    latency_seconds<0,"TIMESTAMP ANOMALY",
    latency_seconds<=sla_threshold,"PASS",
    latency_seconds>sla_threshold,"SLA BREACH")
| table source EventCode latency_seconds sla_threshold readiness
```

![Ingestion readiness recovery](evidence/06_ingestion_readiness_recovery.webp)

### Recovery Results

| Telemetry Source | Original Latency | Recovery Latency | Readiness |
|---|---|---|---|
| Windows Security | 1.129s | 1.129s | PASS |
| Sysmon | 1.094s | 1.094s | PASS |

Both expected telemetry sources returned to their original readiness classifications after the simulated conditions were removed.

Recovery confirms the original indexed events remained available and unchanged.

## 7. SLA Validation Matrix

| Validation Scenario | Expected Classification | Observed Classification | Test Status |
|---|---|---|---|
| Windows Security baseline | PASS | PASS | Verified |
| Sysmon baseline | PASS | PASS | Verified |
| Simulated Security latency increase | SLA BREACH | SLA BREACH | Verified |
| Simulated Sysmon latency increase | SLA BREACH | SLA BREACH | Verified |
| Simulated missing Sysmon source | TIMEOUT | TIMEOUT | Verified |
| Original ingestion readiness restored | PASS | PASS | Verified |
| Missing reference timestamp | UNKNOWN | Not observed | Not tested |
| Negative ingestion latency | TIMESTAMP ANOMALY | Not observed | Not tested |
| Missing source before timeout | WAITING | Not observed | Not tested |

## 8. Operational Detection Impact

| Telemetry Condition | Potential Operational Impact |
|---|---|
| Acceptable ingestion latency | Timely telemetry availability |
| Excessive ingestion latency | Delayed detection and investigation |
| Missing expected source | Reduced investigation visibility |
| Timestamp inconsistency | Unreliable event chronology |
| Missing reference timestamp | Inability to establish timeout reliably |

Telemetry timeliness is an independent detection readiness requirement.

An event may contain all required investigation fields but still arrive too late to support the intended detection window.

## Verified Outcome

* Windows Security ingestion latency was calculated as 1.129 seconds.
* Sysmon ingestion latency was calculated as 1.094 seconds.
* Both sources satisfied the five second laboratory threshold.
* Simulated latency increases produced the expected SLA BREACH classifications.
* Simulated Sysmon exclusion produced a TIMEOUT classification.
* Removing the simulated conditions restored both sources to PASS.
* Original indexed telemetry remained unchanged throughout the simulations.

## Security Significance

Detection reliability depends on telemetry availability, field completeness and ingestion timeliness.

Delayed telemetry can reduce the effectiveness of time sensitive detection rules, event correlation and incident response workflows.

Monitoring ingestion latency alongside field completeness and source availability provides a stronger foundation for identifying detection coverage gaps.

## Evidence Gaps and Limitations

* Latency measurements were limited to one controlled canary recorded by two telemetry sources.
* Splunk indexing timestamps have second level precision, limiting the accuracy of subsecond latency comparisons.
* Network transport delay was not measured independently.
* Endpoint and SIEM clock synchronization accuracy was not independently established.
* Latency increases were simulated mathematically rather than introduced into the forwarding pipeline.
* Source unavailability was simulated using search time exclusions.
* The timeout calculation used a historical event rather than an independently scheduled canary reference.
* The timeout gate checks source presence before elapsed time and therefore cannot independently identify sources that arrive after the threshold.
* If both expected sources are absent, the gate lacks an independent reference timestamp for reliable timeout classification.
* WAITING, UNKNOWN and TIMESTAMP ANOMALY classifications were defined but not experimentally validated.
* Continuous ingestion monitoring, latency distributions and production SLA compliance were not established.
* Actual outage recovery time was not measured.

## Recommended Operational Improvements

* Introduce periodically scheduled canary events with independently recorded execution timestamps.
* Monitor expected telemetry sources even when no events are returned.
* Evaluate source availability and ingestion timeliness independently.
* Detect late arrivals separately from missing source timeouts.
* Validate endpoint and SIEM clock synchronization.
* Collect sufficient samples to establish median and percentile ingestion latency.
* Validate all remaining readiness classifications.
* Establish operational thresholds based on detection requirements and measured telemetry behavior.

These improvements represent future validation opportunities rather than implemented monitoring capabilities.

## Final Assessment

**PASS WITH DOCUMENTED LIMITATIONS**

Both observed telemetry sources satisfied the defined laboratory ingestion threshold.

The controlled simulations successfully demonstrated SLA BREACH and TIMEOUT classifications, followed by restoration of the original PASS results.

The exercise established a foundation for ingestion readiness validation while identifying limitations that must be addressed before implementing continuous operational SLA monitoring.

## Navigation

[Previous Section: Detection Readiness](../04-detection-readiness/README.md)

[Next Section: Final Assessment](../06-final-assessment/README.md)

[Return to Project Overview](../README.md)
