# Windows Telemetry and Detection Readiness

## Project Overview

This project evaluates the reliability of Windows process creation telemetry before it is used for security detection and investigation.

The exercise validates telemetry availability, required field completeness, process relationships, detection effectiveness and ingestion latency using genuine Windows events collected in Splunk Enterprise.

Controlled failure simulations are used to demonstrate how missing fields, unavailable telemetry sources and delayed ingestion can affect detection readiness.

## Project Objectives

* Establish and validate a functional Windows telemetry pipeline.
* Define the minimum telemetry requirements for process creation detection.
* Validate Windows Security Event ID 4688 and Sysmon Event ID 1.
* Assess process image, parent process and command line availability.
* Evaluate detection behavior when required fields are missing.
* Identify missing telemetry sources.
* Measure ingestion latency against a defined laboratory threshold.
* Validate readiness classifications and recovery from simulated failures.
* Document verified findings, supporting evidence and coverage limitations.

## Lab Environment

| Component | Technology |
|---|---|
| Physical Host | MacBook Air M2 |
| Virtualization | UTM |
| Endpoint | Windows |
| Endpoint Name | WIN-SOC |
| SIEM | Splunk Enterprise |
| Log Forwarding | Splunk Universal Forwarder |
| Telemetry | Windows Security and Sysmon |
| Query Language | SPL |

## Project Methodology

1. Establish the telemetry baseline.
2. Define the telemetry contract.
3. Identify expected telemetry.
4. Execute controlled canary activity.
5. Validate actual telemetry.
6. Assess required field completeness.
7. Correlate process creation events.
8. Evaluate detection readiness.
9. Simulate telemetry failures.
10. Validate recovery.
11. Document verified findings.

## Project Documentation

| Section | Description |
|---|---|
| [01 Lab Architecture and Environment](01-lab-environment/README.md) | Infrastructure, connectivity and telemetry pipeline validation |
| [02 Telemetry Baseline and Contract](02-telemetry-baseline/README.md) | Expected telemetry, controlled activity and baseline validation |
| [03 Field Validation and Correlation](03-field-validation/README.md) | Required field completeness and process creation correlation |
| [04 Detection Readiness](04-detection-readiness/README.md) | Detection logic, missing fields and missing source simulations |
| [05 Ingestion Latency](05-ingestion-latency/README.md) | Latency measurement, threshold validation and simulated timeout conditions |
| [06 Final Assessment](06-final-assessment/README.md) | Consolidated findings, readiness assessment and coverage limitations |

## Readiness Classification

| Classification | Description |
|---|---|
| PASS | Applicable telemetry requirements are satisfied |
| SOFT FAIL | Required telemetry is available but essential fields are missing or invalid |
| HARD FAIL | A required telemetry source is unavailable within the defined validation window |

## Verified Ingestion Results

| Telemetry Source | Event ID | Observed Latency | Laboratory Threshold | Result |
|---|---:|---:|---:|---|
| Windows Security | 4688 | 1.129 seconds | 5 seconds | PASS |
| Sysmon | 1 | 1.094 seconds | 5 seconds | PASS |

Both observed process creation events satisfied the defined laboratory ingestion threshold.

## Key Findings

* Telemetry availability does not guarantee detection readiness.
* Missing parent process information reduces investigation context.
* Missing command line information can prevent detection logic from matching controlled activity.
* Missing telemetry sources can create detection coverage gaps.
* Delayed ingestion can affect the timeliness of security monitoring.
* Detection readiness should be evaluated independently of event availability.

## Evidence and Reproducibility

Each relevant project section contains supporting laboratory screenshots, technical commands, SPL queries, verified results and documented limitations.

All evidence originates from the controlled laboratory exercise.

Failure conditions were simulated within Splunk searches without interrupting the underlying telemetry pipeline.

## Scope and Limitations

* The exercise was conducted on a single Windows endpoint.
* Failure scenarios were simulated at search time.
* Actual forwarding interruptions were not tested.
* Production ingestion capacity and sustained performance were not assessed.
* The five second threshold represents a laboratory validation target rather than a contractual service level agreement.
* Enterprise EDR and actual multi customer environments were outside the project scope.

## Security Relevance

Reliable detection engineering requires more than writing detection rules.

The underlying telemetry must be available, sufficiently complete and delivered within an acceptable timeframe.

This project demonstrates a structured approach to identifying telemetry weaknesses before relying on detection results for security monitoring and investigation.


SOC Investigations | Detection Engineering | Cybersecurity Research
