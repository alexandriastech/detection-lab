# Goal
The rule detects parent processes of svchost.exe that are not the expected parent process: services.

# Categorization
These attempts are categorized as

# Strategy Abstract
The strategy will function as follows: 


# Technical Context

# Blind Spots and Assumptions

This strategy relies on the following assumptions: 

A blind spot will occur if any of the assumptions are violated. For instance, the following would not trip the alert: 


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
