# Goal
This rule detects when adversaries attempt to launch suspicious processes renamed as a legitimate svchost.exe to evade detection.

# Categorization
These attempts are categorized as [Stealth / Masquerading: Match Legitimate Resource Name or Location (T1036.005)](https://attack.mitre.org/techniques/T1036/005/).

# Strategy Abstract
The strategy will function as follows: 
- Record InitiatingProcessFileName and FileName for Windows hosts using endpoint detection tooling (DeviceProcessEvents)
- Alert for any InitiatingProcessFileName that is not services.exe with a FileName (child file) of svchost.exe.
- No additional enrichment or whitelisting applied.

# Technical Context
`Svchost.exe` (Service Host) is a windows system process responsible for launching services from .dll files. It is common to observe several `svchost` process [(even 20 or more instances)]((https://learn.microsoft.com/en-us/answers/questions/5681815/how-many-instances-of-svchost-be-in-start-up)) running on a Windows host. Due to large number of svchost.exe instances, it is common for adversaries to target the process by creating an illegimate binary and renaming it to 'svchost.exe' in order to blend into the environment.

For the legitimate svchost.exe, the primary parent process is services.exe and expected folder path: 
C:\Windows\System32\svchost.exe. Seeing otherwise would distinguish it as potentially malicious activity.

For example, an adversary may drop a malicious binary named svchost.exe in C:\Users\Public\ or C:\
Temp and execute it from a process other than services.exe.

# Blind Spots and Assumptions

This strategy relies on the following assumptions: 

A blind spot will occur if any of the assumptions are violated. For instance, the following would not trip the alert: 

Blind Spots:
- MDE is no longer collecting DeviceProcessEvents through the MDE sensor (SENSE service).
- The attacker spoofs the parent process: services.exe; the logic only captures file name and its parent file name, not the hash.

Assumptions:
- Defender for Endpoint has to be onboarded.
- The correlating Sense service is running.
    - Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status" -ErrorAction SilentlyContinue | Select-Object OnboardingState (1 represents Onboarded)
- The Windows host has to be able to send data to Defender.

# False Positives
There are several instances where false positives for this ADS could occur:

Known false positives include:
- Windows Update Activity: wuauserv.exe, msiserver.exe spawning svchost.exe

# Priority
The priority is set to medium under all conditions.

# Validation
Validation can occur for this ADS by performing the following execution on a Windows host: 
```
1. Create a fake svchost.exe to run from Temp in PowerShell:

`New-Item -ItemType Directory -Path C:\Temp -Force`

2. Copy cmd.exe to masquerade as svchost.exe:

`Copy-Item C:\Windows\System32\cmd.exe C:\Temp\svchost.exe`

3. Execute the fake svchost.exe from a non-services.exe parent process (cmd.exe):

`C:\Temp\svchost.exe /c "echo fake-svchost-test`

4. Clean up:

`Remove-Item C:\Temp\svchost.exe`
```

# Response
In the event that this alert fires, the following response procedures are recommended:

1. **Analyze the file hash and reputation:**
   - Use `Get-FileHash` to capture the SHA256 hash of the suspect svchost.exe process.
   - Submit the file hash to VirusTotal or a malware intelligence database to check for known malicious signatures.
   - Compare the hash against other svchost.exe processes running on the same host to identify anomalies.

2. **Verify the execution path:**
   - Confirm whether the svchost.exe is running from `C:\Windows\System32\svchost.exe` (legitimate) or an unexpected location (suspicious).
   - If the path is unexpected, investigate the directory contents for additional suspicious files.

3. **Investigate the parent process chain:**

# Additional Resources
