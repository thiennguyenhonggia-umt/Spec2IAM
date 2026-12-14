# Architectural Design: Dead-Letter Recovery Worker
- **DlqRecoveryLambda**: Reads failed event payloads from SQS queue `events-dlq`, stores error diagnostics in DynamoDB table `FailedEventsAudit`, and alerts operators via SNS topic `OpsAlertsTopic`.
