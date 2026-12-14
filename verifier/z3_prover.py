from z3 import Solver, String, Bool, Or, And, PrefixOf, Not, sat

FORBIDDEN_ACTIONS = [
    "iam:PassRole", "iam:CreatePolicyVersion", "iam:AttachRolePolicy",
    "iam:PutRolePolicy", "sts:AssumeRole", "lambda:UpdateFunctionCode"
]
STRICT_SERVICES = {"s3", "dynamodb", "sqs", "sns", "kms", "lambda"}

def verify_policy_safety(iam_policy: dict, enforce_https_on_s3: bool = True) -> dict:
    solver = Solver()
    req_act, req_res, req_https = String("req_act"), String("req_res"), Bool("req_https")
    allowed = []
    for stmt in iam_policy.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue
        acts = stmt["Action"] if isinstance(stmt["Action"], list) else [stmt["Action"]]
        ress = stmt["Resource"] if isinstance(stmt["Resource"], list) else [stmt["Resource"]]
        act_c = [PrefixOf(a[:-1], req_act) if a.endswith("*") else (req_act == a) for a in acts]
        res_c = [True if r == "*" else (PrefixOf(r[:-1], req_res) if r.endswith("*") else (req_res == r)) for r in ress]
        cond_c = [True]
        if "Bool" in stmt.get("Condition", {}) and "aws:SecureTransport" in stmt["Condition"]["Bool"]:
            cond_c.append(req_https == (str(stmt["Condition"]["Bool"]["aws:SecureTransport"]).lower() == "true"))
        allowed.append(And(Or(*act_c), Or(*res_c), And(*cond_c)))

    if not allowed:
        return {"verified": True, "status": "UNSAT_TRIVIAL", "proof": "Tap quyen rong."}

    v_esc = Or(*[req_act == b for b in FORBIDDEN_ACTIONS])
    v_wild = And(req_res == "*", Or(*[PrefixOf(f"{s}:", req_act) for s in STRICT_SERVICES]))
    violations = [v_esc, v_wild]
    if enforce_https_on_s3:
        violations.append(And(PrefixOf("s3:", req_act), Not(req_https)))

    solver.add(And(Or(*allowed), Or(*violations)))
    if solver.check() == sat:
        m = solver.model()
        return {"verified": False, "status": "SAT_VIOLATION", "counterexample": {"action": str(m[req_act]), "resource": str(m[req_res])}}
    return {"verified": True, "status": "UNSAT_VERIFIED", "proof": "Chung minh toan hoc Z3 thanh cong (UNSAT)."}
