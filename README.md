# Windows Telemetry and Detection Readiness

## Project Overview

A hands-on detection engineering project evaluating whether Windows process creation telemetry is sufficiently complete, available and timely to support reliable security detections.

## Technical Environment

| Component | Technology |
|---|---|
| Infrastructure | MacBook Air M2, UTM |
| Endpoint | WIN-SOC |
| SIEM | Splunk Enterprise |
| Collection | Splunk Universal Forwarder |
| Telemetry | Windows Security 4688, Sysmon Event 1 |
| Query Language | SPL |

## Verified Results

| Validation | Result |
|---|---|
| Expected Telemetry Sources | 2 of 2 observed |
| Sysmon Image | Validated |
| Sysmon ParentImage | Validated |
| Sysmon CommandLine | Validated |
| Baseline Detection | 1 match |
| Missing CommandLine Simulation | 0 matches |
| Missing Source Simulation | HARD FAIL |
| Recovery Validation | PASS |

## Ingestion Latency

| Telemetry Source | Observed Latency | Threshold | Result |
|---|---:|---:|---|
| Windows Security 4688 | 1.129s | 5s | PASS |
| Sysmon Event 1 | 1.094s | 5s | PASS |

## Key Findings

* Indexed telemetry does not guarantee effective detection.
* Missing execution fields can create detection blind spots.
* Source availability and field completeness require independent validation.
* Ingestion timeliness is a critical detection dependency.
* Recovery must be verified against the original baseline.

## Technical Documentation

| Section | Focus |
|---|---|
| [01 Lab Environment](01-lab-environment/README.md) | Infrastructure and telemetry pipeline |
| [02 Telemetry Baseline](02-telemetry-baseline/README.md) | Telemetry contract and controlled canary |
| [03 Field Validation](03-field-validation/README.md) | Execution fields and event correlation |
| [04 Detection Readiness](04-detection-readiness/README.md) | Detection dependencies and failure simulations |
| [05 Ingestion Latency](05-ingestion-latency/README.md) | Latency, thresholds and timeout validation |
| [06 Final Assessment](06-final-assessment/README.md) | Findings, coverage debt and recommendations |

Each relevant section contains SPL queries, original laboratory evidence, verified outcomes and documented limitations.

## Scope and Limitations

* Single Windows endpoint and controlled canary.
* Failure conditions simulated at search time.
* Actual collection outages were not tested.
* Security 4688 field completeness requires further validation.
* The five second threshold is a laboratory target.
* Production operational readiness remains unverified.

## Final Assessment

**PASS WITH DOCUMENTED LIMITATIONS**

The exercise demonstrates why telemetry assurance must precede confidence in detection coverage.


SOC Investigations | Detection Engineering | Cybersecurity Research
