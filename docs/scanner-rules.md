# Scanner Rules (CIS AWS Foundations Benchmark v7.1.0)

## The 15 rules
| # | CIS | Rule | Tier | Severity |
|---|---|---|---|---|
| R1 | 2.5 | Root account has MFA | Account | High |
| R2 | 2.14 | No IAM policy gives full admin (*:*) | Account | High |
| R3 | 3.1.1 | S3 bucket refuses plain HTTP | Account | Medium |
| R4 | 3.1.4 | S3 Block Public Access is on | Account | Critical |
| R5 | 3.2.1 | RDS is encrypted | Database | Medium |
| R6 | 3.2.3 | RDS is not public | Database | High |
| R7 | 4.5 | CloudTrail logs encrypted with KMS | Account | Medium |
| R8 | 4.2 | CloudTrail log validation on | Account | Low |
| R9 | 4.6 | KMS key rotation on | Account | Low |
| R10 | 4.7 | VPC flow logs on | Network | Low |
| R11 | 6.1.1 | Server disks (EBS) encrypted | Web, App | Medium |
| R12 | 6.2 | No NACL opens admin ports to internet | Network | Medium |
| R13 | 6.3 | No security group opens admin ports to internet | Web, App, DB | High |
| R14 | 6.5 | Default security group blocks all | Network | Medium |
| R15 | 6.7 | Servers use IMDSv2 only | Web, App | Medium |

## Traceability
| # | Control | Threats | Prowler check |
|---|---|---|---|
| R1 | Account setup | T-X3 | iam_root_mfa_enabled |
| R2 | C8 | T-W4 | iam_customer_attached_policy_no_administrative_privileges |
| R3 | C9 | T-X1 | s3_bucket_secure_transport_policy |
| R4 | C9 | T-X1 | s3_bucket_level_public_access_block |
| R5 | C6 | T-D2 | rds_instance_storage_encrypted |
| R6 | C5 | T-D1 | rds_instance_no_public_access |
| R7 | C11, C6 | T-X2 | cloudtrail_kms_encryption_enabled |
| R8 | C11 | T-X2 | cloudtrail_log_file_validation_enabled |
| R9 | C6 | T-D2 | kms_cmk_rotation_enabled |
| R10 | C11 | T-X2 | vpc_flow_logs_enabled |
| R11 | C6 | T-D2 | ec2_ebs_default_encryption |
| R12 | C4 | T-D4 | ec2_networkacl_allow_ingress_tcp_port_22 |
| R13 | C3 | T-W1, T-A2 | ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22 |
| R14 | C3 | T-A2 | ec2_securitygroup_default_restrict_traffic |
| R15 | C8 | T-W4 | ec2_instance_imdsv2_enabled |

## Severity count
| Severity | Rules | Count |
|---|---|---|
| Critical | R4 | 1 |
| High | R1, R2, R6, R13 | 4 |
| Medium | R3, R5, R7, R11, R12, R14, R15 | 7 |
| Low | R8, R9, R10 | 3 |

## Open decisions
1. 1. **Four controls have no automated CIS rule.** C1 (WAF), C2 (no public IP), C7 (Secrets Manager) and C10 (backups and deletion protection) are in the secured design, but the CIS Foundations Benchmark has no automated rule that checks them. Proposal: keep the 15 CIS rules and add 4 custom checks (X1 to X4).
2. **Some controls need extra settings to pass the CIS rules.** C3, C4, C6, C8, C9 and C11 each gain one or two settings (for example, IMDSv2 for C8 and VPC flow logs for C11). No new control numbers are needed.
3. **R2 (CIS 2.14) only catches full admin rights (*:*).** The baseline role uses s3:* and rds:*, which would pass. The scanner's R2 should also flag service-wide wildcards, and the report should explain this extension.
4. **CIS v7.1.0 adds 3.2.5 (RDS deletion protection, Manual), which supports C10; it remains a custom check.**
5. **Prowler currently ships a CIS v7.0 mapping.** All 15 rule IDs above are identical in v7.0 and v7.1.0, so the Prowler benchmark compares like with like.
