# Splunk-Windows-SOC-Lab
# Splunk Windows Security Monitoring Lab

## Objective
Build a SOC monitoring environment using Splunk SIEM
to collect and analyze Windows security events.


## Tools Used

- Splunk Enterprise
- Splunk Universal Forwarder
- Windows Event Viewer
- SPL


## Architecture

Windows Endpoint
        |
Universal Forwarder
        |
Splunk SIEM


## Detection Queries


Successful Login

index=* EventCode=4624


Failed Login

index=* EventCode=4625


Multiple Failed Login Detection

index=* EventCode=4625
| stats count by Account_Name


## Skills Learned

- SIEM Configuration
- Windows Log Analysis
- Incident Investigation
- SPL Query Writing
