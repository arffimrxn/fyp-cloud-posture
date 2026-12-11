"""Settings shared by all parts of the scanner."""

PROJECT = "fyp-cloud-posture"     # value of the Project tag on every project resource
REGION = "ap-southeast-2"
PROFILE = "fyp-scan"              # read-only profile (SecurityAudit role)
RESULTS_DIR = "results"           # where scan files are saved

# Severity weights from Table 3.5
WEIGHTS = {"Critical": 10, "High": 5, "Medium": 2, "Low": 1}

# Tiers used in the report. Account-level and network-wide checks share one group (Section 3.8.4).
TIERS = ["Web", "App", "Database", "Account and network"]
