# Architectural Design: Sentinel-Mesh Security Responder
- **SecurityResponderLambda**: Queries incident logs in DynamoDB table `SentinelIncidents` and writes forensic snapshots to S3 bucket `sentinel-forensics-vault` over HTTPS only.
