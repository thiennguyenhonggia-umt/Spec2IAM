# Architectural Design: Encrypted Data Lake Exporter
- **DataExporterLambda**: Reads analytics partitions from S3 bucket `enterprise-lake-curated` over HTTPS only and writes summary reports to S3 bucket `executive-reports-out` over HTTPS only.
