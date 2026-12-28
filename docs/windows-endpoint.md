# Windows 11 ARM64 Endpoint

## Verified local facts

- OS: Microsoft Windows 11 Home
- OS version: 10.0.26300
- Build: 26300
- Architecture: ARM64
- UTM IPv4: `192.168.64.18`
- Interface: Ethernet
- Sysmon service: `Sysmon` running
- Wazuh Agent service: `WazuhSvc` absent

These facts establish the endpoint as Windows ARM64 with Sysmon active. Wazuh Agent is not installed and live telemetry is not established.

## Pending information

The Wazuh Manager IP is required before agent enrollment or connectivity testing. Do not substitute the Mac address, VM guest address, or a guessed endpoint IP.

## Verification commands

Run in PowerShell as Administrator:

```powershell
Get-Service -Name Sysmon64,Sysmon,WazuhSvc -ErrorAction SilentlyContinue |
  Select-Object Name,Status,DisplayName

Get-CimInstance Win32_Service |
  Where-Object { $_.Name -match 'Wazuh|Sysmon' } |
  Select-Object Name,State,StartMode,PathName

Get-EventLog -LogName Microsoft-Windows-Sysmon/Operational -Newest 5 `
  -ErrorAction SilentlyContinue |
  Select-Object TimeGenerated,Message
```

## Connectivity command

Replace `<WAZUH_MANAGER_IP>` only after the manager VM address is known:

```powershell
Test-NetConnection <WAZUH_MANAGER_IP> -Port 1514
Test-NetConnection <WAZUH_MANAGER_IP> -Port 1515
Test-NetConnection <WAZUH_MANAGER_IP> -Port 55000
Test-NetConnection <WAZUH_MANAGER_IP> -Port 9200
```

Port 1514 is the agent-to-manager channel. Port 1515 is enrollment. Port 55000 is the Wazuh Manager API. Port 9200 is the Wazuh Indexer API. SentinelX consumes 55000 only for optional agent status and 9200 for event ingestion.

## Installation boundary

Wazuh Agent and Sysmon installation remain pending. Do not install or configure them until the manager IP and deployment method are known and the Mac/VM network route is verified.
