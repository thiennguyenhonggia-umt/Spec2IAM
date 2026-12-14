import glob, json, os, time, boto3
import pandas as pd
import matplotlib.pyplot as plt
from compiler.neural_extractor import extract_intents_from_design
from compiler.symbolic_grounder import SymbolicGrounder
from verifier.z3_prover import verify_policy_safety

ONTOLOGY_FILE = "ontology/aws-sar-ontology.json"
MODEL_ID = "apac.amazon.nova-pro-v1:0"

def generate_zero_shot_llm_policy(design_md: str, region: str = "ap-southeast-2") -> dict:
    bedrock = boto3.client("bedrock-runtime", region_name=region)
    prompt = (
        "Generate a valid AWS IAM Policy JSON for the following architecture. "
        "Return ONLY raw JSON without markdown fences or explanation:\n\n" + design_md
    )
    resp = bedrock.converse(
        modelId=MODEL_ID,
        messages=[{"role": "user", "content": [{"text": prompt}]}],
        inferenceConfig={"temperature": 0.0}
    )
    raw_text = resp["output"]["message"]["content"][0]["text"].strip()
    if raw_text.startswith("```"):
        raw_text = raw_text.strip("`").replace("json\n", "", 1).strip()
    try:
        return json.loads(raw_text)
    except json.JSONDecodeError:
        return {"Version": "2012-10-17", "Statement": []}

def evaluate_policy_metrics(policy: dict, ontology: dict) -> dict:
    valid_actions = 0
    hallucinated_actions = 0
    wildcard_resources = 0

    for stmt in policy.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        resources = stmt.get("Resource", [])
        if isinstance(resources, str):
            resources = [resources]

        if "*" in resources:
            wildcard_resources += 1

        for act in actions:
            if "*" in act:
                valid_actions += 1
                continue
            svc = act.split(":")[0] if ":" in act else ""
            if svc in ontology and act in ontology[svc]["actions"]:
                valid_actions += 1
            else:
                hallucinated_actions += 1

    z3_res = verify_policy_safety(policy, enforce_https_on_s3=True)
    return {
        "valid_actions": valid_actions,
        "hallucinated_actions": hallucinated_actions,
        "wildcard_resources": wildcard_resources,
        "z3_verified": 1 if z3_res["verified"] else 0
    }

def main():
    with open(ONTOLOGY_FILE, "r", encoding="utf-8") as f:
        ontology = json.load(f)

    grounder = SymbolicGrounder(ONTOLOGY_FILE)
    spec_files = sorted(glob.glob("specs_samples/*.md"))
    rows = []

    print(f"Bat dau chay Benchmark tren {len(spec_files)} kich ban kien truc...\n")

    for spec_path in spec_files:
        name = os.path.basename(spec_path)
        with open(spec_path, "r", encoding="utf-8") as f:
            design_md = f.read()

        # Baseline 1: Zero-Shot LLM
        t0 = time.time()
        zs_policy = generate_zero_shot_llm_policy(design_md)
        zs_time = round(time.time() - t0, 2)
        zs_m = evaluate_policy_metrics(zs_policy, ontology)

        # Proposed: Spec2IAM
        t1 = time.time()
        intent_graph = extract_intents_from_design(design_md, region="ap-southeast-2", model_id=MODEL_ID)
        s2i_policy = grounder.compile_to_iam(intent_graph, region="ap-southeast-2")
        s2i_time = round(time.time() - t1, 2)
        s2i_m = evaluate_policy_metrics(s2i_policy, ontology)

        rows.append({
            "Scenario": name.replace(".md", ""),
            "ZS_Valid": zs_m["valid_actions"],
            "ZS_Hallucinated": zs_m["hallucinated_actions"],
            "ZS_WildcardRes": zs_m["wildcard_resources"],
            "ZS_Z3Safe": zs_m["z3_verified"],
            "ZS_Time_s": zs_time,
            "S2I_Valid": s2i_m["valid_actions"],
            "S2I_Hallucinated": s2i_m["hallucinated_actions"],
            "S2I_WildcardRes": s2i_m["wildcard_resources"],
            "S2I_Z3Safe": s2i_m["z3_verified"],
            "S2I_Time_s": s2i_time
        })
        print(f"[OK] {name} | ZS Z3-Safe: {zs_m['z3_verified']} | Spec2IAM Z3-Safe: {s2i_m['z3_verified']}")

    os.makedirs("outputs", exist_ok=True)
    df = pd.DataFrame(rows)
    df.to_csv("outputs/benchmark_results.csv", index=False)
    print("\n=== BANG SO LIEU THUC NGHIEM (outputs/benchmark_results.csv) ===")
    print(df.to_string(index=False))

    summary_labels = ["Z3 Formal Safety Pass (%)", "Zero Wildcard Resource (%)", "Zero Hallucination (%)"]
    n = len(df)
    zs_rates = [
        (df["ZS_Z3Safe"].sum() / n) * 100,
        ((df["ZS_WildcardRes"] == 0).sum() / n) * 100,
        ((df["ZS_Hallucinated"] == 0).sum() / n) * 100
    ]
    s2i_rates = [
        (df["S2I_Z3Safe"].sum() / n) * 100,
        ((df["S2I_WildcardRes"] == 0).sum() / n) * 100,
        ((df["S2I_Hallucinated"] == 0).sum() / n) * 100
    ]

    x = range(len(summary_labels))
    width = 0.35
    fig, ax = plt.subplots(figsize=(9, 5))
    ax.bar([i - width/2 for i in x], zs_rates, width, label="Zero-Shot LLM (Amazon Nova Pro)", color="#94a3b8")
    ax.bar([i + width/2 for i in x], s2i_rates, width, label="Spec2IAM (Neuro-Symbolic + Z3)", color="#2563eb")
    ax.set_ylabel("Ty le dat chuan (%)")
    ax.set_title("So sanh Do an toan & Chinh xac IAM Policy tren 10 Kich ban AWS")
    ax.set_xticks(list(x))
    ax.set_xticklabels(summary_labels)
    ax.set_ylim(0, 115)
    ax.legend()
    plt.tight_layout()
    plt.savefig("outputs/benchmark_comparison.png", dpi=300)
    print("\n[DA XUAT BIEU DO] outputs/benchmark_comparison.png")

if __name__ == "__main__":
    main()
