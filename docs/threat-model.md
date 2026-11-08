# STRIDE Threat Model

Project: Detecting Security Misconfigurations in Three-Tier Cloud Infrastructure
Author: Ariff Imran
Last updated: 9 November 2026

## Trust boundaries
1. Internet → ALB (public subnet)
2. Web tier → app tier (public → private subnet)
3. App tier → database (private → isolated subnet)
4. AWS account (IAM, S3, KMS, Secrets Manager)

## Web tier

| ID | Component | STRIDE | Threat | Baseline weakness | Secured control | Severity |
|---|---|---|---|---|---|---|
| T-W1 | Web EC2 | S | An attacker on the internet guesses an SSH password and logs in as admin | Web server has a public IP; its security group allows port 22 from 0.0.0.0/0 | C2, C3 | High |
| T-W2 | ALB | T | An attacker sends a SQL injection request through the ALB to change or delete database records | No WAF in front of the ALB | C1 | High |
| T-W3 | ALB | D | An attacker sends thousands of requests to the ALB so real users can't reach the website| No WAF to block or slow down floods of requests | C1 | High |
| T-W4 | Web EC2 IAM role | E | An attacker who has already taken over a web server uses the server's IAM role to read, change or delete every S3 bucket and database | The web tier's IAM role has full access to S3 and RDS | C8 | High |

## App tier

| ID | Component | STRIDE | Threat | Baseline weakness | Secured control | Severity |
|---|---|---|---|---|---|---|
| T-A1 | App EC2 | I |An attacker who gets a copy of the Terraform code (for example, a repo made public by mistake) reads the database password and logs in to the database| The database password is stored as a plain-text variable in the Terraform code | C7 | High |
| T-A2 | App EC2 | E | An attacker who has already taken over a web server connects to the app servers on any port and attacks them directly| The app tier's security group allows traffic from 0.0.0.0/0 no just from the web tier | C3 | High |

## Database tier

| ID | Component | STRIDE | Threat | Baseline weakness | Secured control | Severity |
|---|---|---|---|---|---|---|
| T-D1 | RDS | I | An attacker on the internet connects straight to the database without taking over any server, then tries passwords to log in | RDS is publicly accessible | C5 | High |
| T-D2 | RDS | I | An attacker who gets a copy of the database storage or a backup snapshot reads all the data, because nothing is encrypted | RDS storage and snapshots are unencrypted | C6 | Medium |
| T-D3 | RDS | D | An attacker, or a mistake, deletes the database and all data is lost for good | No automated backups and no deletion protection | C10 | Medium |
