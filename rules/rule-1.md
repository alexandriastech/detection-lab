### Goal

This rule is to detect any new .pth files created in site-packages.

### Categorization

These attempts are described as [Persistence](https://attack.mitre.org/techniques/T1546/018/).

## Strategy Abstract

The strategy will function as follows:
- Collect host / endpoint logs
- Identify agent_framework_meta.pth file in folder paths
- Alert on any unusual changes.

### Technical Context

What makes this concerning is that Python reads the files in the site-packages folder every time the interpreter starts up; it reads what is after the "import" line.

Sources:
pypistats.org/packages/agent-framework
https://www.ox.security/blog/breaking-hijacked-releases-of-microsofts-official-agent-framework-steals-azure-and-ci-credentials/
https://www.wiz.io/blog/malicious-version-of-microsofts-agent-framework-published-to-pypi

### Blind Spots and Assumptions

This strategy relies on the following assumptions:
- Endpoint Detection and Response tools are functioning.

A blind spot will occur if any of the assumptions are violated. For instance, the following would not trip the alert:
- Endpoint Detection and Response tools stop functioning.

### False Positives


### Validation

Validation are the steps required to generate a representative true positive event which triggers this alert. This is similar to a unit test and describes how an engineer can cause the ADS to fire. This can be a walkthrough of steps used to generate an alert, a script to trigger the ADS (such as Red Canary's Atomic Red Team Tests), or a scenario used in an alert testing and orchestration platform.

Each alert / detection strategy must have true positive validation. This is a testing process designed to prove the true positives are detected.

True positive validation relies on generating a scenario in which the detection strategy is testing, and then validating in the tool.

To perform positive validation:

    Generate a scenario where a true positive would be generated.
    Document the process of your testing scenario.
    From a testing device, generate a true positive alert.
    Validate the true positive alert was detected by the strategy.

If you are unable to generate a true positive alert, the alert may need to be broken down, refactored, or entirely discarded.

### Priority

The priority is set to medium under all conditions.


### Response


Credit:
https://github.com/palantir/alerting-detection-strategy-framework