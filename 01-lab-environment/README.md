# 01 Lab Architecture and Environment

## Objective

Establish and validate the Windows telemetry pipeline required for detection readiness testing using Splunk Enterprise, Windows Security and Sysmon.

## Lab Environment

| Component | Configuration |
|---|---|
| Physical Host | MacBook Air M2 |
| Operating System | macOS |
| Virtualization | UTM |
| Windows Endpoint | WIN-SOC |
| SIEM | Splunk Enterprise |
| Log Forwarding | Splunk Universal Forwarder |
| Telemetry | Windows Security and Sysmon |
| Index | windows |
| Query Language | SPL |

## Network Configuration

| Component | Configuration |
|---|---|
| Windows Endpoint | 192.168.64.20 |
| macOS Virtual Interface | 192.168.64.1 |
| Splunk Receiving Port | TCP 9997 |
| Splunk Web Interface | 127.0.0.1:8000 |

## Lab Architecture

```mermaid
flowchart TD
    A[Windows Endpoint] --> B[Windows Security]
    A --> C[Sysmon]
    B --> D[Splunk Universal Forwarder]
    C --> D
    D -->|TCP 9997| E[Splunk Enterprise]
    E --> F[Windows Index]
    F --> G[Telemetry Validation]
    F --> H[Detection Readiness]
    F --> I[Ingestion Latency]
```

## 1. Splunk Enterprise Availability

The native Splunk Enterprise installation was started on macOS and access to Splunk Web was successfully established.

![Splunk Enterprise availability](evidence/01_splunk_web_availability.webp)

**Figure 1:** Successful access to the Splunk Enterprise web interface.

## 2. Receiving Port Configuration

Splunk receiving was enabled on TCP port 9997 to accept forwarded Windows telemetry.

![Splunk receiving port](evidence/02_splunk_receiving_port_9997.webp)

**Figure 2:** TCP port 9997 enabled for incoming telemetry.

## 3. Network Connectivity and Forwarding

Connectivity between the Windows endpoint and the Splunk receiver was validated using PowerShell.

```powershell
Test-NetConnection -ComputerName 192.168.64.1 -Port 9997
```

Observed result:

```text
TcpTestSucceeded : True
```

The forwarding destination was verified using:

```powershell
& "C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" list forward-server
```

Verified active destination:

```text
192.168.64.1:9997
```

The initial inactive forwarding state was resolved after establishing receiver availability and restoring the forwarding destination.

## 4. Live Windows Telemetry Ingestion

The following SPL query was used to inspect incoming Windows telemetry.

```spl
index=windows
| stats count by host source sourcetype EventCode
| sort - count
```

![Live Windows telemetry ingestion](evidence/03_live_windows_telemetry_ingestion.webp)

**Figure 3:** Live Windows telemetry indexed from WIN-SOC.

## Observed Telemetry

| Event ID | Description | Count |
|---|---|---:|
| 4688 | Process creation | 76 |
| 4624 | Successful logon | 6 |
| 4672 | Special privileges assigned to new logon | 6 |
| Other events | System and Application events | 14 |
| Total | Windows events | 102 |

The results confirmed successful ingestion of Windows Security, System and Application events.

## Required Telemetry Sources

| Source | Event ID | Purpose |
|---|---:|---|
| Windows Security | 4688 | Process creation auditing |
| Sysmon Operational | 1 | Detailed process creation telemetry |

Detailed validation of both process creation sources is covered in subsequent project sections.

## Verified Outcome

* Splunk Enterprise was accessible.
* TCP port 9997 was enabled.
* Windows endpoint connectivity was established.
* The forwarding destination was confirmed active during the exercise.
* Live Windows telemetry was successfully indexed.
* Windows Security Event ID 4688 was available for subsequent validation.

## Security Significance

Reliable detection engineering begins with a functional telemetry pipeline.

Validating receiver availability, network connectivity and event ingestion establishes the foundation for assessing telemetry completeness and detection readiness.

## Evidence Gaps and Limitations

* Screenshots of the successful TCP connectivity test and final active forwarding destination are not included in this evidence collection.
* Sysmon service status and input configuration are not independently demonstrated by the three included screenshots.
* The environment consists of a single Windows endpoint.
* Production ingestion capacity was not evaluated.
* High availability and forwarding redundancy were not tested.

## Final Assessment

**PASS**

The Windows telemetry pipeline was operational and suitable for subsequent controlled telemetry validation.

## Navigation

[Next Section: Telemetry Baseline and Contract](../02-telemetry-baseline/README.md)

[Return to Project Overview](../README.md)
