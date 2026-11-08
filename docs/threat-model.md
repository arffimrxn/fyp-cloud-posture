# STRIDE Threat Model

- **Project:** Detecting Security Misconfigurations in Three-Tier Cloud Infrastructure Using Automated IaC-Integrated Posture Scanning
- **Author:** Ariff Imran
- **Last updated:** 9 November 2026

## Scope
**In scope:** the three-tier AWS design (load balancer with WAF, web tier, app tier, RDS database) inside one VPC in a single AWS region , NAT gateway (off by default to save cost) plus the account-level services it uses (IAM, S3, KMS, Secrets Manager). Both variants are modelled: **secured** and **baseline**.

**Out of scope:** physical attacks, social engineering, insider threats, application-code flaws (apart from basic WAF validation), runtime threat detection, and other platforms (Azure, GCP, Kubernetes).

## Assumptions
1. The attacker starts on the internet with no credentials.
2. AWS secures the underlying cloud (hardware, data centres). We are responsible for how we configure our resources in it (the AWS shared responsibility model).
3. The application running on the servers is a simple placeholder; flaws in its code are out of scope.
4. Only one variant is deployed at a time, in an isolated AWS account.

## Method
1. Mark the trust boundaries on the architecture (listed below).
2. For each component, check all six STRIDE categories: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege.
3. For each threat, record the baseline setting that allows it, the secured control that blocks it, and a severity.
4. Check coverage: every control answers at least one threat, and every STRIDE category is considered.

## Severity scale
| Severity | Rule | Proposed weight | Threats |
|---|---|---|---|
| Critical | Anyone on the internet can reach the data or take control directly, with no extra step | 10 | T-X1 |
| High | Serious damage, but needs one extra step (a password, a prior takeover) | 5 | T-W1, T-W2, T-W3, T-W4, T-A1, T-A2, T-D1, T-X3 |
| Medium | Weakens a defence or removes a safety net, but cannot be used on its own | 2 | T-D2, T-D3, T-D4, T-X2 |
| Low | Missing good practice with little direct risk | 1 | None yet |

Weights are proposed; the risk score per tier is the sum of the weights of its findings.

## Trust boundaries
1. Internet → ALB (public subnet)
2. Web tier → app tier (public → private subnet)
3. App tier → database (private → isolated subnet)
4. AWS account (IAM, S3, KMS, Secrets Manager)

## Web tier

| ID | Component | STRIDE | Threat | Baseline weakness | Secured control | Severity |
|---|---|---|---|---|---|---|
| T-W1 | Web EC2 | S | An attacker on the internet tries to log in to the web server over SSH using a stolen key or weak credentials | Web server has a public IP; its security group allows port 22 from 0.0.0.0/0 | C2, C3 | High |
| T-W2 | ALB | T | An attacker sends a SQL injection request through the ALB to change or delete database records | No WAF in front of the ALB | C1 | High |
| T-W3 | ALB | D | An attacker sends thousands of requests to the ALB so real users can't reach the website| No WAF to block or slow down floods of requests | C1 | High |
| T-W4 | Web EC2 IAM role | E | An attacker who has already taken over a web server uses the server's IAM role to read, change or delete every S3 bucket and database | The web tier's IAM role has full access to S3 and RDS | C8 | High |

## App tier

| ID | Component | STRIDE | Threat | Baseline weakness | Secured control | Severity |
|---|---|---|---|---|---|---|
| T-A1 | App EC2 | I |An attacker who gets a copy of the Terraform code (for example, a repo made public by mistake) reads the database password and logs in to the database| The database password is stored as a plain-text variable in the Terraform code | C7 | High |
| T-A2 | App EC2 | E | An attacker who has already taken over a web server connects to the app servers on any port and attacks them directly| The app tier's security group allows traffic from 0.0.0.0/0 not just from the web tier | C3 | High |

## Database tier

| ID | Component | STRIDE | Threat | Baseline weakness | Secured control | Severity |
|---|---|---|---|---|---|---|
| T-D1 | RDS | I | An attacker on the internet connects straight to the database without taking over any server, then tries passwords to log in | RDS is publicly accessible | C5 | High |
| T-D2 | RDS | I | An attacker who gets a copy of the database storage or a backup snapshot reads all the data, because nothing is encrypted | RDS storage and snapshots are unencrypted | C6 | Medium |
| T-D3 | RDS | D | An attacker, or a mistake, deletes the database and all data is lost for good | No automated backups and no deletion protection | C10 | Medium |
| T-D4 | Database subnet | E | An attacker who has taken over a web server tries to reach the database subnet directly, skipping the app tier | The database subnet uses the default network ACL, which allows all traffic | C4 | Medium |

## Account level

| ID | Component | STRIDE | Threat | Baseline weakness | Secured control | Severity |
|---|---|---|---|---|---|---|
| T-X1 | S3 bucket | I | Anyone on the internet reads or downloads the files in the bucket without logging in | S3 Block Public Access is off and the bucket allows public reads | C9 | Critical |
| T-X2 | AWS account activity | R | Someone turns off the database encryption or deletes resources, and afterwards nobody can tell who did it or when | No CloudTrail: actions in the account are not recorded | New: C11 CloudTrail logging | Medium |
| T-X3 | AWS root account | S | An attacker steals the root account password and logs in with full control of the account | No MFA (second login check) on the root account | Account setup: MFA on root | High |

## Coverage check
| Control | Threats |
|---|---|
| C1 WAF | T-W2, T-W3 |
| C2 No public IP on web servers | T-W1 |
| C3 Tier-to-tier security groups | T-W1, T-A2 |
| C4 Database NACL | T-D4 |
| C5 RDS not public | T-D1 |
| C6 KMS encryption | T-D2 |
| C7 Secrets Manager | T-A1 |
| C8 Least-privilege IAM | T-W4 |
| C9 S3 Block Public Access and encryption | T-X1 |
| C10 Backups and deletion protection | T-D3 |
| C11 CloudTrail logging (proposed) | T-X2 |
| Account setup: MFA on root | T-X3 |

All six STRIDE categories are covered: S (T-W1, T-X3), T (T-W2), R (T-X2), I (T-A1, T-D1, T-D2, T-X1), D (T-W3, T-D3), E (T-W4, T-A2, T-D4).

## Security requirements
| ID | Requirement | Control | Threats addressed |
|---|---|---|---|
| SR1 | All web traffic must pass through AWS WAF managed rules before reaching the load balancer | C1 | T-W2, T-W3 |
| SR2 | Web servers must not have public IP addresses and must be reachable only through the load balancer | C2 | T-W1 |
| SR3 | Each tier's security group must accept traffic only from the security group of the tier before it (ALB → web → app → database) | C3 | T-W1, T-A2 |
| SR4 | The database subnet must have its own network ACL that allows traffic only from the app subnet and denies everything else | C4 | T-D4 |
| SR5 | The database must not be publicly accessible | C5 | T-D1 |
| SR6 | The database storage and snapshots must be encrypted with a KMS key | C6 | T-D2 |
| SR7 | The database password must be stored in Secrets Manager, fetched at runtime, and never appear in plain text in Terraform code or state | C7 | T-A1 |
| SR8 | Each tier's IAM role must allow only the specific actions and resources that tier needs, with no wildcard (*) or FullAccess policies | C8 | T-W4 |
| SR9 | The S3 bucket must have Block Public Access turned on and default encryption enabled | C9 | T-X1 |
| SR10 | The database must have automated backups and deletion protection enabled | C10 | T-D3 |
| SR11 | Every action in the account must be recorded by a CloudTrail trail that covers all regions | C11 (proposed) | T-X2 |
| SR12 | The root account must have MFA enabled | Account setup | T-X3 |

## Open questions for the supervisor
1. Add **C11 CloudTrail logging** to the secured variant to cover Repudiation?
2. **Root MFA** is a manual account setup, the same in both variants. Keep it as a scanner check even though it shows no difference?
3. Which **AWS region** to use (cost versus distance from Malaysia)?
4. Are the proposed **severity weights** (10 / 5 / 2 / 1) acceptable?
