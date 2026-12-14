# Architectural Design: RAG Knowledge Ingestion
- **RagIngestLambda**: Reads PDF chunks from S3 bucket `knowledge-base-raw` over HTTPS only, invokes Bedrock model `amazon.titan-embed-text-v2:0`, and stores metadata in DynamoDB table `VectorIndexMeta`.
