import json, re
from compiler.schema import SpecIntentGraph, ArchitecturalIntent

class SymbolicGrounder:
    def __init__(self, ontology_path: str):
        with open(ontology_path, "r", encoding="utf-8") as f:
            self.ontology = json.load(f)

    def _tokenize(self, text: str) -> set[str]:
        words = re.sub(r"([a-z])([A-Z])", r"\1 \2", text)
        return {t for t in re.split(r"[\s_\-:]+", words.lower()) if len(t) > 1}

    def _match_actions(self, intent: ArchitecturalIntent) -> list[str]:
        svc = intent.service.lower()
        if svc not in self.ontology:
            return []
        hint_tokens = self._tokenize(intent.semantic_action_hint)
        scored = []
        for full_act, meta in self.ontology[svc]["actions"].items():
            if meta["access_level"] != intent.operation_type:
                continue
            res_lower = [rt.lower() for rt in meta["resource_types"]]
            if res_lower and intent.target_resource_type.lower() not in res_lower:
                continue
            suffix = full_act.split(":")[1]
            overlap = len(hint_tokens.intersection(self._tokenize(suffix)))
            if overlap > 0:
                bonus = 5 if "".join(intent.semantic_action_hint.lower().split()) == suffix.lower() else 0
                scored.append((overlap + bonus, full_act))
        if not scored:
            return []
        scored.sort(key=lambda x: x[0], reverse=True)
        return sorted([a for s, a in scored if s >= scored[0][0]])

    def _resolve_arn(self, intent: ArchitecturalIntent, account_id: str, region: str) -> str:
        svc = intent.service.lower()
        templates = self.ontology.get(svc, {}).get("arns", {})
        rtype = intent.target_resource_type.lower()
        raw_arn = next((v for k, v in templates.items() if k.lower() == rtype), None)
        if not raw_arn:
            fallback = {
                ("s3", "bucket"): f"arn:aws:s3:::{intent.target_resource_name}",
                ("s3", "object"): f"arn:aws:s3:::{intent.target_resource_name}/*",
                ("dynamodb", "table"): f"arn:aws:dynamodb:{region}:{account_id}:table/{intent.target_resource_name}",
                ("bedrock", "foundation-model"): f"arn:aws:bedrock:{region}::foundation-model/{intent.target_resource_name}",
                ("sqs", "queue"): f"arn:aws:sqs:{region}:{account_id}:{intent.target_resource_name}",
                ("sns", "topic"): f"arn:aws:sns:{region}:{account_id}:{intent.target_resource_name}",
            }
            return fallback.get((svc, rtype), "*")
        res = (raw_arn.replace("${Partition}", "aws").replace("${Region}", region).replace("${Account}", account_id)
               .replace("${BucketName}", intent.target_resource_name).replace("${ObjectName}", "*")
               .replace("${TableName}", intent.target_resource_name).replace("${ModelId}", intent.target_resource_name)
               .replace("${QueueName}", intent.target_resource_name).replace("${TopicName}", intent.target_resource_name))
        return re.sub(r"\$\{[^}]+\}", "*", res)

    def _build_condition(self, intent: ArchitecturalIntent) -> dict | None:
        sc = intent.security_constraint
        if not sc or sc.condition_type == "None":
            return None
        if sc.condition_type == "HttpsOnly":
            return {"Bool": {"aws:SecureTransport": "true"}}
        if sc.condition_type == "VpcOnly" and sc.expected_value:
            return {"StringEquals": {"aws:SourceVpc": sc.expected_value}}
        return None

    def compile_to_iam(self, graph: SpecIntentGraph, account_id: str = "123456789012", region: str = "ap-southeast-2") -> dict:
        stmts = []
        for idx, intent in enumerate(graph.intents):
            acts = self._match_actions(intent)
            if not acts:
                continue
            clean_sub = re.sub(r"[^a-zA-Z0-9]", "", intent.subject_component)
            stmt = {"Sid": f"Stmt{idx+1:02d}{clean_sub[:20]}", "Effect": "Allow", "Action": acts, "Resource": self._resolve_arn(intent, account_id, region)}
            cond = self._build_condition(intent)
            if cond:
                stmt["Condition"] = cond
            stmts.append(stmt)
        return {"Version": "2012-10-17", "Statement": stmts}
