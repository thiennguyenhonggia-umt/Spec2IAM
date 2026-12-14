# Architectural Design: Knowledge-to-Spec Compiler
- **CompilerLambda**:
  - Reads raw PDF files from S3 bucket `kiro-spec-artifacts` over HTTPS only.
  - Writes compiled Markdown specs to S3 bucket `kiro-spec-artifacts` over HTTPS only.
  - Invokes Bedrock foundation model `anthropic.claude-3-5-sonnet-20241022-v2:0`.
  - Records job status by writing items into DynamoDB table `KiroJobsTable`.
