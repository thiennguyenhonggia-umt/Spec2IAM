import copy, fnmatch, json
from verifier.z3_prover import verify_policy_safety

def _is_permitted(policy: dict, action: str, resource: str) -> bool:
    for stmt in policy.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue
        acts = stmt["Action"] if isinstance(stmt["Action"], list) else [stmt["Action"]]
        ress = stmt["Resource"] if isinstance(stmt["Resource"], list) else [stmt["Resource"]]
        if any(fnmatch.fnmatch(action, p) for p in acts) and any(fnmatch.fnmatch(resource, p) for p in ress):
            return True
    return False

def run_cegis_verification_loop(candidate_policy: dict, ontology_path: str, bucket_name: str = "kiro-spec-artifacts", table_name: str = "KiroJobsTable", account_id: str = "123456789012", region: str = "ap-southeast-2") -> dict:
    with open(ontology_path, "r", encoding="utf-8") as f:
        ontology = json.load(f)
    expected_calls = [
        ("s3:PutObject", f"arn:aws:s3:::{bucket_name}/specs/demo/design.md"),
        ("s3:GetObject", f"arn:aws:s3:::{bucket_name}/specs/demo/design.md"),
        ("dynamodb:PutItem", f"arn:aws:dynamodb:{region}:{account_id}:table/{table_name}"),
        ("dynamodb:UpdateItem", f"arn:aws:dynamodb:{region}:{account_id}:table/{table_name}")
    ]
    curr = copy.deepcopy(candidate_policy)
    patches = []
    for it in range(1, 6):
        missing = next(((a, r) for a, r in expected_calls if not _is_permitted(curr, a, r)), None)
        if not missing:
            z3_res = verify_policy_safety(curr, enforce_https_on_s3=True)
            return {"success": z3_res["verified"], "iterations": it, "patches_applied": patches, "final_policy": curr, "z3_certificate": z3_res}
        act, res = missing
        svc = act.split(":")[0]
        if svc not in ontology or act not in ontology[svc]["actions"]:
            raise ValueError(f"Action khong hop le: {act}")
        stmt = {"Sid": f"CegisPatch{len(curr['Statement'])+1:02d}", "Effect": "Allow", "Action": [act], "Resource": res}
        if svc == "s3":
            stmt["Condition"] = {"Bool": {"aws:SecureTransport": "true"}}
        curr["Statement"].append(stmt)
        patches.append({"iteration": it, "patched_action": act, "patched_resource": res})
    return {"success": False, "reason": "Max iterations reached"}
