import json, os
from ontology.build_ontology import build_core_ontology
from compiler.neural_extractor import extract_intents_from_design
from compiler.symbolic_grounder import SymbolicGrounder
from verifier.cegis_loop import run_cegis_verification_loop

ONTOLOGY_FILE = "ontology/aws-sar-ontology.json"
SAMPLE_SPEC = "specs_samples/kiro_spec_compiler_design.md"

def main():
    if not os.path.exists(ONTOLOGY_FILE):
        build_core_ontology(["s3", "dynamodb", "lambda", "bedrock", "sqs", "sns", "kms", "iam", "logs"], ONTOLOGY_FILE)
    with open(SAMPLE_SPEC, "r", encoding="utf-8") as f:
        design_md = f.read()
    print("--- [1] Trich xuat Intent Graph qua Amazon Bedrock ---")
    graph = extract_intents_from_design(design_md, region="ap-southeast-2")
    print(json.dumps(graph.model_dump(), indent=2, ensure_ascii=False))
    print("--- [2] Bien dich sang Candidate IAM Policy ---")
    candidate = SymbolicGrounder(ONTOLOGY_FILE).compile_to_iam(graph, region="ap-southeast-2")
    print(json.dumps(candidate, indent=2))
    print("--- [3] Kiem chung CEGIS & Z3 SMT ---")
    report = run_cegis_verification_loop(candidate, ONTOLOGY_FILE)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if report.get("success"):
        with open("verified_iam_policy.json", "w", encoding="utf-8") as f:
            json.dump(report["final_policy"], f, indent=2)
        print("\n[THANH CONG] Da xuat verified_iam_policy.json!")

if __name__ == "__main__":
    main()
