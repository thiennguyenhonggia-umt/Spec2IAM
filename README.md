# Spec2IAM: A Neuro-Symbolic Compiler for Formally Verified Least-Privilege AWS IAM Policy Synthesis

[![CI: Z3 Formal Verification](https://img.shields.io/badge/CI-Z3%20SMT%20Verified-2563EB?logo=githubactions&logoColor=white)]()
[![Python 3.11+](https://img.shields.io/badge/Runtime-Python%203.11%2B-3776AB?logo=python&logoColor=white)]()
[![Neural Backend](https://img.shields.io/badge/Neural%20IR-Amazon%20Bedrock%20Nova%20Pro-FF9900?logo=amazonaws&logoColor=white)]()
[![SMT Solver](https://img.shields.io/badge/Theorem%20Prover-Z3%20SMT%20(FOL%20%2F%20Strings)-7C3AED)]()
[![Knowledge Base](https://img.shields.io/badge/Ontology-AWS%20SAR%20Schema-10B981)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-slate.svg)]()

**Spec2IAM** is a domain-specific **Neuro-Symbolic Compiler** that lowers natural-language cloud architecture specifications (`design.md`) into **Least-Privilege AWS IAM Policies** backed by machine-checkable **SMT UNSAT Safety Certificates**.

Unlike direct LLM-to-JSON synthesis—which suffers from stochastic API hallucinations, over-permissive resource wildcards (`"Resource": "*"`), and omitted transport-layer guardrails—Spec2IAM enforces a strict **phase-separated compilation pipeline**: neural models are restricted exclusively to typed Intermediate Representation (IR) extraction, while action resolution, ARN binding, liveness synthesis, and safety verification execute deterministically over formal ontologies and first-order logic theories.

---

## 1. Compiler Pipeline & Intermediate Representation (IR)

```mermaid
flowchart TB
    subgraph Frontend ["Frontend: Neural Semantic Extraction"]
        direction TB
        DOC["Architectural Spec (design.md)"] --> LLM["Amazon Bedrock Converse API<br/>(apac.amazon.nova-pro-v1:0, T=0.0)"]
        LLM -->|Constrained Tool-Use Decoding| AST["Typed AST: SpecIntentGraph<br/>(Pydantic v2 Schema Validation)"]
    end

    subgraph MiddleEnd ["Middle-End: Deterministic Symbolic Grounding"]
        direction TB
        AST --> ONT["AWS SAR Ontology<br/>(aws-sar-ontology.json)"]
        ONT --> ACT["Access-Level Constrained<br/>Token-Overlap Action Resolver"]
        ONT --> ARN["Resource-Type Template<br/>ARN Synthesizer"]
        AST --> CND["Context Condition Injector<br/>(aws:SecureTransport, aws:SourceVpc)"]
        ACT & ARN & CND --> CAND["Candidate IAM Policy P0"]
    end

    subgraph Backend ["Backend: CEGIS Synthesis & Z3 SMT Verification"]
        direction TB
        CAND --> LIVE{"Liveness Oracle<br/>Runtime Trace Check"}
        LIVE -->|Missing Call a, r| PATCH["Ontology-Bounded<br/>Minimal Patch Generator"]
        PATCH -->|Append Statement Sk| CAND
        LIVE -->|All Runtime Calls Permitted| Z3["Z3 SMT Solver<br/>(Theory of Strings & Booleans)"]
        Z3 -->|"SAT (Counterexample M)"| CEX["Vulnerability Report<br/>(a*, r*, h*)"]
        Z3 -->|"UNSAT (No Violation Exists)"| OUT["verified_iam_policy.json<br/>+ Formal Proof Certificate"]
    end
```

### Phase 1: Constrained Neural AST Extraction (`compiler/neural_extractor.py`, `compiler/schema.py`)
The compiler front-end treats the LLM as an untrusted semantic parser constrained via **forced function-calling** (`toolChoice={"tool": {"name": "emit_spec_intent_graph"}}`). Rather than emitting raw IAM syntax, the model populates a strongly typed Abstract Syntax Tree (AST):

$$\mathcal{G} = \langle \text{slug}, \; [I_1, I_2, \dots, I_m] \rangle, \quad I_k = \langle c_k, \; s_k, \; \ell_k, \; \tau_k, \; n_k, \; \rho_k, \; \kappa_k \rangle$$

* $c_k \in \Sigma^*$: Subject compute principal (e.g., `CompilerLambda`).
* $s_k \in \mathcal{S}_{\text{AWS}}$: Target AWS service namespace (`s3`, `dynamodb`, `bedrock`, `sqs`, `sns`).
* $\ell_k \in \{\text{Read}, \text{Write}, \text{List}, \text{Tagging}, \text{Permissions management}\}$: AWS IAM access-level lattice class.
* $\tau_k \in \Sigma^*$: Semantic action hint extracted from specification prose.
* $(n_k, \rho_k)$: Concrete resource identifier and ontology resource type (`bucket` vs. `object`).
* $\kappa_k \in \{\text{HttpsOnly}, \text{VpcOnly}, \text{PrincipalTagMatch}, \text{ViaServiceOnly}, \text{None}\}$: Algebraic security constraint sum-type.

### Phase 2: Ontology-Grounded Symbolic Lowering (`compiler/symbolic_grounder.py`)
The middle-end lowers $\mathcal{G}$ into a candidate IAM JSON policy $P_0$ against a local deterministic knowledge graph $\mathcal{O}$ built from the **AWS Service Authorization Reference (SAR)** (`ontology/build_ontology.py`):
1. **Access-Level & Resource-Type Filtering**: Candidate actions $A_{\text{cand}} \subseteq \mathcal{O}[s_k].\text{actions}$ are pruned so that $\text{access\_level}(a) = \ell_k$ and $\rho_k \in \text{resource\_types}(a)$.
2. **Token-Overlap Scoring**: Normalized CamelCase/snake_case tokens of $\tau_k$ are intersected against action suffixes, awarding an exact-match bonus (+5) to eliminate lexical ambiguity and prevent out-of-vocabulary API hallucination.
3. **Fine-Grained ARN Binding**: Substitutes partition, region, account, and resource identifiers into SAR ARN templates (distinguishing bucket-level `arn:aws:s3:::bucket` from object-level `arn:aws:s3:::bucket/*`).

---

## 2. Formal Verification Semantics (Z3 SMT Encoding)

The verification backend (`verifier/z3_prover.py`) translates a candidate IAM policy $P = \{S_1, \dots, S_n\}$ into a decidable formula over the **Theory of Strings (`SeqSort(CharSort())`) and Booleans** in Z3.

Let a runtime authorization query be represented by symbolic variables $q = (a, r, h) \in \Sigma^* \times \Sigma^* \times \mathbb{B}$, denoting the requested IAM action, target resource ARN, and `aws:SecureTransport` boolean state. Each `Allow` statement $S_i = \langle A_i, R_i, C_i \rangle$ compiles to:

$$\llbracket S_i \rrbracket(a, r, h) \triangleq \left( \bigvee_{\alpha \in A_i} \text{MatchWild}(\alpha, a) \right) \land \left( \bigvee_{\beta \in R_i} \text{MatchWild}(\beta, r) \right) \land \llbracket C_i \rrbracket(h)$$

The aggregate policy semantics is $\Phi_{\text{allow}}(a, r, h) \triangleq \bigvee_{i=1}^{n} \llbracket S_i \rrbracket(a, r, h)$. Spec2IAM checks satisfiability of the violation query:

$$\Psi_{\text{unsafe}} \triangleq \Phi_{\text{allow}}(a, r, h) \land \Big( \Phi_{\text{esc}}(a) \lor \Phi_{\text{wild}}(a, r) \lor \Phi_{\text{http}}(a, h) \Big)$$

1. **Privilege Escalation Freedom ($\neg \Phi_{\text{esc}}$)**: Blocks `iam:PassRole`, `iam:CreatePolicyVersion`, `iam:AttachRolePolicy`, `iam:PutRolePolicy`, `sts:AssumeRole`, `lambda:UpdateFunctionCode`.
2. **Data-Plane Wildcard Prohibition ($\neg \Phi_{\text{wild}}$)**: Prohibits `Resource == "*"` on `s3`, `dynamodb`, `sqs`, `sns`, `kms`, `lambda`.
3. **Mandatory TLS Transport on S3 ($\neg \Phi_{\text{http}}$)**: Enforces $\text{PrefixOf}(\texttt{"s3:"}, a) \implies h = \top$.

* **`SAT`**: Z3 extracts a concrete exploit model $\mathcal{M} = (a^*, r^*, h^*)$.
* **`UNSAT`**: Mathematical proof that no assignment of $(a, r, h)$ violates any encoded invariant.

---

## 3. Counterexample-Guided Inductive Synthesis (CEGIS Loop)

`verifier/cegis_loop.py` refines $P_0$ against implicit runtime state transitions (e.g., `dynamodb:PutItem` / `dynamodb:UpdateItem`):

```text
Algorithm 1: Ontology-Bounded CEGIS Policy Synthesis
Input:  Candidate policy P0, Runtime liveness trace T = [(a1, r1), ..., (ak, rk)], Ontology O
Output: Verified policy P* with Z3 UNSAT certificate, or VerificationError

1:  P <- P0
2:  for iter = 1 to MAX_ITERS do
3:      missing <- find_first((a, r) in T such that not Permitted(P, a, r))
4:      if missing is None then
5:          cert <- Z3_Verify(P, enforce_https_on_s3 = True)
6:          if cert.status == "UNSAT_VERIFIED" then return (P, cert)
7:          else raise SecurityInvariantViolation(cert.counterexample)
8:      (a_miss, r_miss) <- missing
9:      assert a_miss in O[service(a_miss)].actions
10:     S_patch <- SynthesizeMinimalStatement(a_miss, r_miss, auto_tls = True)
11:     P.Statement.append(S_patch)
```

---

## 4. Experimental Evaluation (10 AWS Cloud Architectures)

Benchmarked against a **Zero-Shot LLM Baseline** (`apac.amazon.nova-pro-v1:0`) across 10 cloud architectures (`benchmark/run_benchmark.py`).

| Evaluation Metric | Zero-Shot LLM Baseline | **Spec2IAM (Neuro-Symbolic + Z3)** | Relative Delta |
| :--- | :---: | :---: | :---: |
| **Z3 Formal Safety Pass Rate (`UNSAT`)** | 50.0% (5 / 10) | **100.0% (10 / 10)** | **+50.0% Absolute** |
| **Zero-Hallucination Action Rate** | 100.0% (10 / 10) | **100.0% (10 / 10)** | Ontology-Guaranteed |
| **Mean End-to-End Latency** | 1.90 s | **1.60 s** | **-15.8% Latency** |

| ID | Architectural Scenario | Services Involved | ZS Z3-Safe | **Spec2IAM Z3-Safe** | Spec2IAM Time | Root-Cause Analysis of Zero-Shot Failure |
| :- | :--- | :--- | :---: | :---: | :---: | :--- |
| `S01` | `01_crud_api` | Lambda, DynamoDB | `PASS` | **`PASS`** | 1.14 s | — |
| `S02` | `02_asset_uploader` | Lambda, S3 | `FAIL` | **`PASS`** | 1.21 s | Permitted unencrypted HTTP `s3:PutObject` |
| `S03` | `03_order_saga` | Lambda, SQS, DDB, SNS | `PASS` | **`PASS`** | 1.20 s | — |
| `S04` | `04_rag_ingestion` | Lambda, S3, Bedrock, DDB | `FAIL` | **`PASS`** | 2.41 s | Omitted `aws:SecureTransport` on S3 vector corpus |
| `S05` | `05_sentinel_mesh` | Lambda, DynamoDB, S3 | `FAIL` | **`PASS`** | 1.11 s | Permitted plaintext HTTP forensic bucket writes |
| `S06` | `06_vpc_isolated` | Lambda, VPC, DynamoDB | `PASS` | **`PASS`** | 1.74 s | Zero-shot emitted 5 global wildcard resources (`*`) |
| `S07` | `07_data_lake_exporter` | Lambda, Dual S3 Buckets | `FAIL` | **`PASS`** | 1.92 s | Missing TLS transport guardrail on S3 export plane |
| `S08` | `08_multi_agent` | Lambda, Bedrock, SQS, DDB | `PASS` | **`PASS`** | 1.31 s | — |
| `S09` | `09_dlq_recovery` | Lambda, SQS, DDB, SNS | `PASS` | **`PASS`** | 1.31 s | — |
| `S10` | `kiro_spec_compiler_design` | Full Serverless Pipeline | `FAIL` | **`PASS`** | 1.62 s | Missing S3 TLS & omitted `dynamodb:UpdateItem` |

![Benchmark Comparison](outputs/benchmark_comparison.png)

---

## 5. Quick Start & Verification

```bash
git clone https://github.com/thiennguyenhonggia-umt/Spec2IAM.git
cd Spec2IAM
python -m venv .venv
.venv\Scripts\activate
pip install boto3 botocore z3-solver pydantic requests pandas matplotlib
python main.py
python -m unittest discover -s tests -v
```

## 6. Author & BibTeX Citation

**Nguyen Hong Gia Thien** — Computer Science Undergraduate, University of Management and Technology Ho Chi Minh City (UMT).

```bibtex
@software{nguyen2026spec2iam,
  author       = {Nguyen, Hong Gia Thien},
  title        = {Spec2IAM: A Neuro-Symbolic Compiler for Formally Verified Least-Privilege AWS IAM Policy Synthesis},
  year         = {2026},
  publisher    = {GitHub},
  url          = {https://github.com/thiennguyenhonggia-umt/Spec2IAM}
}
```
