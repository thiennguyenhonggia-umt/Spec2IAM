# Architectural Design: Multi-Agent Workflow Orchestrator
- **AgentRouterLambda**: Invokes Bedrock foundation model `apac.amazon.nova-pro-v1:0`, dispatches tasks to SQS queue `agent-subtasks-q`, and updates workflow state in DynamoDB table `AgentSessions`.
