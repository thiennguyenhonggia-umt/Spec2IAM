# Spec2IAM: Neuro-Symbolic IAM Policy Synthesis with CEGIS & Formal Z3 Verification

**Spec2IAM** compiles natural-language architectural specifications (`design.md`) into mathematically verified **Least-Privilege AWS IAM Policies**.

## 1. Architecture Overview
1. **Neural Intent Extraction (Amazon Bedrock):** Parses `design.md` into a structured `SpecIntentGraph` using strict Pydantic tool schemas.
2. **Deterministic Symbolic Grounding (AWS SAR Ontology):** Maps intents to official AWS SAR actions, resolves fine-grained ARNs, and enforces context conditions (`aws:SecureTransport`, `aws:SourceVpc`).
3. **CEGIS & Z3 SMT Formal Verification:** Iteratively patches missing runtime permissions via CEGIS and proves via **Z3 Theorem Prover** (`UNSAT`) zero privilege escalation vectors and zero global wildcard (`*`) data resources.

## 2. Benchmark Results (10 AWS Architectures)
| Metric | Zero-Shot LLM | **Spec2IAM (Ours)** |
| ::-- | :---: | :---: |
| **Z3 Formal Safety Pass Rate** | 50.0% (5/10) | **100.0% (10/10)** |
| **Ziro-Hallucination Action Rate** | 100.0% | **100.0%** |
| **Average Compilation Latency** | ~1.91s | **~1.48s** |

![Benchmark Comparison](outputs/benchmark_comparison.png)

## 3. Quick Start
```bash
python -m venv .venv
.venv\Scripts\activate
pip install boto3 botocore z3-solver pydantic requests pandas matplotlib
python main.py
```

## Author
**Nguyen Hong Gia Thien** — Computer Science Student at University of Management and Technology Ho Chi Minh City (UMT).
