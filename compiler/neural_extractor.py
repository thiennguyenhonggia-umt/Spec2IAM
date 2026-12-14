import boto3
from compiler.schema import SpecIntentGraph

def extract_intents_from_design(
    design_markdown: str,
    region: str = "ap-southeast-2",
    model_id: str = "apac.amazon.nova-pro-v1:0"
) -> SpecIntentGraph:
    bedrock = boto3.client("bedrock-runtime", region_name=region)
    tool_schema = SpecIntentGraph.model_json_schema()
    system_prompt = (
        "Ban la Kien truc su Bao mat AWS chuyen ve Least Privilege. Hay phan ra tai lieu design.md "
        "thanh cac nut y dinh nguyen tu. Tach rieng thao tac S3 bucket (resource_type='bucket') va "
        "S3 object (resource_type='object'). Neu co yeu cau HTTPS/VPC/KMS, dien vao security_constraint."
    )
    response = bedrock.converse(
        modelId=model_id,
        system=[{"text": system_prompt}],
        messages=[{"role": "user", "content": [{"text": f"Trich xuat SpecIntentGraph:\n\n{design_markdown}"}]}],
        toolConfig={
            "tools": [{
                "toolSpec": {
                    "name": "emit_spec_intent_graph",
                    "description": "Xuat do thi y dinh phan quyen",
                    "inputSchema": {"json": tool_schema}
                }
            }],
            "toolChoice": {"tool": {"name": "emit_spec_intent_graph"}}
        },
        inferenceConfig={"temperature": 0.0}
    )
    tool_use = next((b["toolUse"] for b in response["output"]["message"]["content"] if "toolUse" in b), None)
    if not tool_use:
        raise RuntimeError("Bedrock khong tra ve toolUse.")
    return SpecIntentGraph.model_validate(tool_use["input"])
