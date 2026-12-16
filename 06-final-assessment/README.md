# 06 Final Assessment

## Executive Summary

This project evaluated Windows process creation telemetry readiness using live Windows Security and Sysmon events collected through Splunk Enterprise.

The assessment focused on telemetry availability, field completeness, event correlation, detection effectiveness and ingestion timeliness.

Controlled failure simulations demonstrated how missing fields, excluded telemetry sources and increased ingestion latency can affect detection reliability.

The project established a reproducible foundation for telemetry readiness assessment while identifying limitations that must be addressed before operational deployment.

## 1. Assessment Scope

| Component | Configuration |
|---|---|
| Endpoint | WIN-SOC |
| SIEM | Splunk Enterprise |
| Collection Agent | Splunk Universal Forwarder |
| Index | windows |
| Windows Security Event | 4688 |
| Sysmon Event | 1 |
| Canary Identifier | SOC_TELEMETRY_CANARY_002 |
| Laboratory SLA | 5 seconds |
| Failure Validation | Controlled search time simulation |

## 2. Assessment Methodology

```mermaid
flowchart TD
    A[Telemetry Baseline] --> B[Telemetry Contract]
    B --> C[Expected Telemetry]
    C --> D[Controlled Canary]
    D --> E[Actual Telemetry]
    E --> F[Field Validation]
    F --> G[Event Correlation]
    G --> H[Detection Readiness]
    H --> I[Failure Simulation]
    I --> J[Recovery Validation]
    J --> K[Final Assessment]
```

Each validation stage compared expected behavior against observed telemetry and documented the resulting readiness classification.

## 3. Consolidated Validation Results

| Validation Area | Observed Outcome | Assessment |
|---|---|---|
| Telemetry Collection | Live Windows events indexed | PASS |
| Windows Security Availability | Event 4688 observed | PASS |
| Sysmon Availability | Event 1 observed | PASS |
| Sysmon Process Image | Expected value observed | PASS |
| Sysmon Parent Process | Expected value observed | PASS |
| Sysmon Command Line | Expected value observed | PASS |
| Cross Source Correlation | Matching canary and endpoint | PASS |
| Baseline Detection | One matching event | PASS |
| Missing Parent Process | SOFT FAIL observed | Verified |
| Missing Command Line | SOFT FAIL observed | Verified |
| Detection Failure | Zero matches after field exclusion | Verified |
| Missing Sysmon Source | HARD FAIL observed | Verified |
| Missing Security Source | HARD FAIL observed | Verified |
| Ingestion Latency | Both sources below threshold | PASS |
| Simulated Latency Breach | SLA BREACH observed | Verified |
| Simulated Source Timeout | TIMEOUT observed | Verified |
| Recovery Validation | Original results restored | PASS |

PASS classifications apply only to the demonstrated laboratory scenarios.

## 4. Telemetry Contract Assessment

| Requirement | Sysmon Event 1 | Security Event 4688 |
|---|---|---|
| Source Availability | Verified | Verified |
| Endpoint Identification | Verified | Verified |
| Event Timestamp | Verified | Verified |
| Canary Identification | Verified | Verified |
| Process Image | Verified | Not independently validated |
| Parent Process | Verified | Not independently validated |
| Command Line | Verified | Not independently validated |
| Ingestion Threshold | PASS | PASS |

Sysmon satisfied the demonstrated execution field requirements.

Windows Security source availability, canary identification and ingestion timeliness were verified. Equivalent field completeness requires further independent validation.

## 5. Readiness Classification Framework

| Classification | Meaning |
|---|---|
| PASS | Demonstrated validation requirements satisfied |
| SOFT FAIL | Required execution fields unavailable |
| HARD FAIL | Expected telemetry source unavailable within the evaluated scope |
| SLA BREACH | Calculated latency exceeds the defined threshold |
| TIMEOUT | Expected telemetry remains absent beyond the evaluated threshold |
| WAITING | Expected telemetry absent but threshold not exceeded |
| UNKNOWN | Insufficient information for classification |
| TIMESTAMP ANOMALY | Negative calculated ingestion latency |

The classifications were implemented across separate validation gates.

WAITING, UNKNOWN and TIMESTAMP ANOMALY were defined but not experimentally demonstrated.

## 6. Ingestion Latency Assessment

| Telemetry Source | Observed Latency | Laboratory Threshold | Result |
|---|---|---|---|
| Windows Security Event 4688 | 1.129 seconds | 5 seconds | PASS |
| Sysmon Event 1 | 1.094 seconds | 5 seconds | PASS |

Both observed events satisfied the defined laboratory ingestion threshold.

These measurements represent estimated event to index latency for a single controlled canary.

They do not establish continuous ingestion performance, network transport latency or production SLA compliance.

## 7. Detection Dependency Assessment

The controlled detection relied on three Sysmon execution fields.

| Dependency | Detection Purpose | Failure Impact |
|---|---|---|
| Image | Identify the executed process | Reduced process identification |
| ParentImage | Establish the execution relationship | Reduced parent process visibility |
| CommandLine | Identify the controlled execution pattern | Demonstrated detection failure |

The missing command line simulation produced zero detection matches despite the underlying process creation event remaining indexed.

This established that event availability alone does not guarantee detection effectiveness.

## 8. Detection Coverage Debt

| Identified Gap | Operational Risk | Recommended Action | Priority |
|---|---|---|---|
| Incomplete Security field validation | Unverified detection dependencies | Validate equivalent Security event fields | High |
| Missing required execution fields | Potential false negatives | Implement field completeness monitoring | High |
| Missing expected telemetry sources | Reduced investigation visibility | Implement independent source monitoring | High |
| Simulated rather than actual collection failures | Unverified pipeline resilience | Conduct controlled collection interruption tests | High |
| Historical timeout reference | Unreliable operational timeout assessment | Introduce independent canary scheduling | High |
| Late arrival classification | Delayed events may receive PASS | Separate availability and timeliness gates | High |
| Limited latency sample | Unverified sustained ingestion performance | Collect repeated latency measurements | Medium |
| Unverified clock synchronization | Potential timestamp inaccuracies | Validate endpoint and SIEM time synchronization | Medium |
| Untested readiness branches | Incomplete classification validation | Test remaining readiness conditions | Medium |
| Limited execution scenarios | Unverified broader detection effectiveness | Expand controlled process execution variations | Medium |

Priorities represent proposed remediation order for this laboratory assessment rather than measured production risk ratings.

## 9. Failure and Recovery Assessment

| Failure Scenario | Failure Result | Recovery Result |
|---|---|---|
| ParentImage excluded | SOFT FAIL | PASS |
| CommandLine excluded | SOFT FAIL | PASS |
| Required detection field excluded | Zero matches | One match |
| Sysmon source excluded | HARD FAIL | PASS |
| Security source excluded | HARD FAIL | PASS |
| Simulated latency increase | SLA BREACH | PASS |
| Simulated missing source timeout | TIMEOUT | PASS |

All demonstrated failure scenarios were performed through controlled search time simulations.

Recovery was established by removing the simulated conditions and confirming restoration of the original results.

No actual endpoint logging interruption, forwarding outage or indexed event modification was introduced during these simulations.

## 10. Key Technical Findings

### Finding 1: Telemetry Availability Is Not Detection Readiness

An indexed event may remain available while required detection fields are missing.

The command line exclusion demonstrated that recorded activity can become invisible to field dependent detection logic.

### Finding 2: Field Completeness Requires Semantic Validation

A populated field does not necessarily contain an accurate or meaningful value.

Required field presence must be evaluated alongside expected execution behavior.

### Finding 3: Complementary Telemetry Improves Investigation Context

Windows Security and Sysmon both recorded the controlled process creation activity.

Their combined availability supported cross source corroboration.

The loss of either source reduced the available investigation context within the simulated result set.

### Finding 4: Ingestion Timeliness Is an Independent Requirement

Telemetry can be available and contain the required fields while still arriving outside an acceptable detection window.

Source availability and ingestion timeliness must therefore be evaluated independently.

### Finding 5: Timeout Logic Requires an Independent Reference

The demonstrated timeout gate relied on the timestamp of an available historical event.

A reliable operational implementation requires an independent execution reference to evaluate missing telemetry, including scenarios where all expected sources are absent.

### Finding 6: Detection Recovery Requires Verification

Removing a simulated failure condition is not sufficient evidence of recovery by itself.

The original field values, detection matches, source counts and ingestion classifications must be evaluated again.

## 11. Operational Readiness Checklist

| Readiness Requirement | Status |
|---|---|
| Live telemetry collection established | Demonstrated |
| Expected source availability validated | Demonstrated |
| Sysmon execution fields validated | Demonstrated |
| Security execution fields independently validated | Not yet tested |
| Cross source canary correlation | Demonstrated |
| Baseline detection match | Demonstrated |
| Missing field classification | Demonstrated |
| Missing source classification | Demonstrated |
| Detection failure caused by missing field | Demonstrated |
| Single canary ingestion measurement | Demonstrated |
| Simulated latency breach classification | Demonstrated |
| Simulated missing source timeout | Demonstrated |
| Search time recovery validation | Demonstrated |
| Actual logging interruption testing | Not yet tested |
| Actual forwarding interruption testing | Not yet tested |
| Independent canary scheduling | Not yet tested |
| Late arrival detection | Not yet tested |
| Continuous telemetry health monitoring | Not yet tested |
| Sustained ingestion performance | Not yet tested |
| Production operational readiness | Not established |

## 12. SOC and Detection Engineering Relevance

This project demonstrates practical reasoning across several security monitoring responsibilities.

### SOC Investigation

* Validate telemetry before interpreting detection results.
* Establish process execution context.
* Correlate complementary event sources.
* Identify missing investigation evidence.
* Distinguish absent activity from unavailable detection context.

### Detection Engineering

* Identify required detection dependencies.
* Validate field availability and expected values.
* Demonstrate controlled detection failure conditions.
* Evaluate source availability independently.
* Document detection coverage debt.
* Verify recovery against the original baseline.

### MSSP Operational Relevance

The demonstrated methodology is relevant to managed security monitoring environments where telemetry quality can vary across monitored endpoints.

Potential applications include telemetry onboarding validation, detection dependency assessment, monitoring health checks and investigation evidence quality review.

The project does not establish professional MSSP experience, customer SLA compliance or real multi tenant monitoring capabilities.

## 13. Evidence Index

| Project Section | Supporting Evidence |
|---|---|
| Lab Environment | [Environment Evidence](../01-lab-environment/evidence/) |
| Telemetry Baseline | [Baseline Evidence](../02-telemetry-baseline/evidence/) |
| Field Validation | [Field Validation Evidence](../03-field-validation/evidence/) |
| Detection Readiness | [Detection Readiness Evidence](../04-detection-readiness/evidence/) |
| Ingestion Latency | [Ingestion Latency Evidence](../05-ingestion-latency/evidence/) |

The original technical evidence is retained within its corresponding project section.

## 14. Recommended Next Steps

1. Independently validate Windows Security Event 4688 execution fields.
2. Establish repeatable canary execution with independent reference timestamps.
3. Validate all remaining readiness classifications.
4. Conduct approved controlled collection interruption tests.
5. Measure actual collection recovery times.
6. Establish ingestion latency distributions using repeated samples.
7. Implement independent source availability and field completeness monitoring.
8. Validate detection behavior across additional execution scenarios.
9. Develop operational readiness thresholds based on measured requirements.
10. Reassess detection coverage debt after remediation.

These activities are recommended future work and are not represented as completed project outcomes.

## 15. Evidence Gaps and Limitations

* The assessment used one monitored Windows endpoint.
* The controlled canary represented a limited process execution scenario.
* Windows Security execution field completeness was not independently established.
* Field and source failures were simulated at search time.
* Actual logging and forwarding outages were not introduced.
* Actual collection recovery times were not measured.
* Latency measurements were limited to one event from each expected source.
* Clock synchronization accuracy was not independently verified.
* Index timestamp precision limits subsecond latency interpretation.
* Continuous operational monitoring was not implemented.
* Enterprise EDR capabilities were not evaluated.
* Real customer environments and multi tenant monitoring were not assessed.
* Production detection effectiveness remains unverified.

## Final Assessment

**PASS WITH DOCUMENTED LIMITATIONS**

The project successfully demonstrated the defined laboratory telemetry readiness scenarios using live Windows process creation events.

The assessment established the relationship between telemetry availability, field completeness, event correlation, detection effectiveness and ingestion timeliness.

Controlled failure simulations demonstrated how detection logic can fail even when the underlying activity has been recorded.

Recovery validation confirmed restoration of the original search results after removing the simulated conditions.

The completed work provides a reproducible foundation for further telemetry assurance and detection engineering validation.

Production operational readiness has not been established.

## Conclusion

Reliable detection engineering begins with reliable telemetry.

Before interpreting a detection result, analysts and detection engineers must understand whether the expected events arrived, whether required fields contain meaningful values and whether the telemetry arrived within an acceptable timeframe.

Detection coverage should be validated through observable evidence rather than assumed from the existence of a configured detection rule.


SOC Investigations and Detection Engineering

[GitHub](https://github.com/WiLL75G)

## Navigation

[Previous Section: Ingestion Latency](../05-ingestion-latency/README.md)

[Return to Project Overview](../README.md)
