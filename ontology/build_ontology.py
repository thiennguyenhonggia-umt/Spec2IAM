import json, os, requests

ONTOLOGY_SOURCE_URL = "https://raw.githubusercontent.com/salesforce/policy_sentry/master/policy_sentry/shared/data/iam-definition.json"

def build_core_ontology(target_services: list[str], output_path: str) -> None:
    print("[Ontology] Dang tai dac ta AWS Service Authorization Reference...")
    resp = requests.get(ONTOLOGY_SOURCE_URL, timeout=30)
    resp.raise_for_status()
    full_data = resp.json()
    filtered = {}
    for svc in target_services:
        if svc not in full_data:
            continue
        info = full_data[svc]
        actions_map = {}
        for act_name, meta in info.get("privileges", {}).items():
            res_types = [rt for rt in meta.get("resource_types", {}).keys() if rt != ""]
            cond_keys = set(meta.get("condition_keys", []))
            for rt_meta in meta.get("resource_types", {}).values():
                if isinstance(rt_meta, dict):
                    cond_keys.update(rt_meta.get("condition_keys", []))
            actions_map[f"{svc}:{act_name}"] = {
                "access_level": meta.get("access_level", "Unknown"),
                "resource_types": res_types,
                "condition_keys": sorted(list(cond_keys))
            }
        arn_formats = {k: v.get("arn", "*") for k, v in info.get("resources", {}).items()}
        filtered[svc] = {"prefix": svc, "arns": arn_formats, "actions": actions_map}

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(filtered, f, indent=2)
    print(f"[Ontology] Da luu {len(filtered)} dich vu tai {output_path}")
