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
    A[Windows Endpoint] --> B[Windows Security Event ID 4688]
    A --> C[Sysmon Event ID 1]
    B --> D[Splunk Universal Forwarder]
    C --> D
    D -->|TCP 9997| E[Splunk Enterprise]
    E --> F[Windows Index]
    F --> G[Telemetry Validation]
    F --> H[Detection Readiness]
    F --> I[Ingestion Latency]
```

## 1. Windows Service Validation

The Splunk Universal Forwarder and Sysmon services were inspected to establish their operational status.

The initial forwarding destination was inactive and required further connectivity validation.

![Windows service validation](evidence/01_service_validation_initial_forwarder_state.webp)

**Figure 1:** Windows service validation and initial forwarding destination status.

## 2. Splunk Enterprise Availability

The native Splunk Enterprise installation was started on macOS.

Access to Splunk Web was successfully established.

![Splunk Enterprise availability](evidence/01_splunk_web_availability.webp)

**Figure 2:** Splunk Enterprise web interface availability.

## 3. Receiving Port Configuration

Splunk receiving was enabled on TCP port 9997 to accept forwarded Windows telemetry.

![Splunk receiving port](evidence/02_splunk_receiving_port_9997.webp)

**Figure 3:** Splunk receiving port configuration.

## 4. Network Connectivity and Forwarding

Connectivity between the Windows endpoint and the Splunk receiver was validated using PowerShell.

```powershell
Test-NetConnection -ComputerName 192.168.64.1 -Port 9997
```

Observed result:

```text
TcpTestSucceeded : True
```

The forwarding destination was subsequently verified using:

```powershell
& "C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" list forward-server
```

Verified active destination:

```text
192.168.64.1:9997
```

The initial inactive forwarding state was resolved after establishing receiver availability and restoring the forwarding destination.

## 5. Live Windows Telemetry Ingestion

Live Windows telemetry was successfully indexed in Splunk.

Historical training datasets were excluded from the live telemetry validation.

![Live Windows telemetry](evidence/03_live_windows_telemetry_ingestion.webp)

**Figure 4:** Successful ingestion of live Windows telemetry.

## 6. Local Sysmon Telemetry

Local Sysmon events were inspected to confirm telemetry availability at the Windows endpoint.

![Local Sysmon events](evidence/05_local_sysmon_events.webp)

**Figure 5:** Sysmon event availability at the endpoint.

## 7. Sysmon Input Configuration

The Splunk Universal Forwarder input configuration was inspected to validate Sysmon event collection.

![Sysmon input configuration](evidence/06_sysmon_input_configuration.webp)

**Figure 6:** Sysmon Operational event collection configuration.

## Required Telemetry Sources

| Source | Event ID | Purpose |
|---|---:|---|
| Windows Security | 4688 | Process creation auditing |
| Sysmon Operational | 1 | Detailed process creation telemetry |

## Verified Outcome

* Splunk Enterprise was operational.
* Windows endpoint connectivity was established.
* The forwarding destination was confirmed active.
* Live Windows telemetry was successfully indexed.
* Local Sysmon telemetry was available.
* The telemetry pipeline supported subsequent process creation validation.

## Security Significance

Detection reliability depends on the availability and integrity of the underlying telemetry pipeline.

Validating endpoint services, network connectivity, receiver configuration and event ingestion establishes the foundation for reliable detection engineering.

## Evidence Gaps and Limitations

* Separate screenshots of the successful TCP connectivity test and final active forwarding destination are not included.
* The initial forwarding screenshot records the inactive state.
* The environment consists of a single Windows endpoint.
* Production ingestion capacity was not evaluated.
* High availability and forwarding redundancy were not tested.

## Final Assessment

**PASS**

The laboratory telemetry pipeline was operational and suitable for controlled detection readiness testing.

## Navigation

[Next Section: Telemetry Baseline and Contract](../02-telemetry-baseline/README.md)

[Return to Project Overview](../README.md)
