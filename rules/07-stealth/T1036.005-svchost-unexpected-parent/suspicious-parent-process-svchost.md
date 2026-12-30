# Goal
The rule detects parent processes of svchost.exe that are not the expected parent process: services.exe.

# Categorization
These attempts are categorized as [Stealth /  Masquerading: Match Legitimate Resource Name or Location](https://attack.mitre.org/techniques/T1036/005/).

# Strategy Abstract
The strategy will function as follows: 
- Look for any process that is not services.exe loading svchost.exe.

# Technical Context
Svchost.exe (Service Host) is a windows system process responsible for launching services from .dll files. The parent process is services.exe. The typical folder path is listed as C:\Windows\System32\svchost.exe. 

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

# Priority
The priority is set to medium under all conditions.

# Validation
Validation can occur for this ADS by performing the following execution on a Windows host: 
```
```

# Response


# Additional Resources
