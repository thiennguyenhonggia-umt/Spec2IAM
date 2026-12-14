# Architectural Design: Order Saga Processor
- **OrderLambda**: Reads order messages from SQS queue `incoming-orders-q`, writes order records to DynamoDB table `OrdersTable`, and publishes notifications to SNS topic `OrderEventsTopic`.
