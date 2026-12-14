# Architectural Design: VPC-Isolated Financial Processor
- **LedgerLambda**: Runs inside `vpc-0a1b2c3d4e5f` and writes transaction entries to DynamoDB table `LedgerRecords` restricted to `vpc-0a1b2c3d4e5f` only.
