# Spec2IAM: A Neuro-Symbolic Compiler for Verified Least-Privilege AWS IAM Policy Synthesis

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)]()
[![AWS Bedrock](https://img.shields.io/badge/Neural%20Layer-Amazon%20Bedrock%20Nova%20Pro-FF9900?logo=amazonaws&logoColor=white)]()
[![Formal Verification](https://img.shields.io/badge/Formal%20Verifier-Z3%20SMT%20Solver-2563EB)]()
[![Ontology](https://img.shields.io/badge/Grounding-AWS%20SAR%20Ontology-10B981)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-slate.svg)]()

**Spec2IAM** is a hallucination-free **Neuro-Symbolic Compiler** that translates natural-language serverless architectural specifications (`design.md`) into mathematically verified, least-privilege **AWS IAM Policies**. By decoupling semantic intent extraction from deterministic ontology grounding and formal SMT theorem proving, Spec2IAM prevents API hallucinations, wildcard resource over-permissioning, and missing transport-layer security constraints.

---

## 1. System Architecture & Neuro-Symbolic Pipeline

```mermaid
flowchart LR
    A[Architectural Spec<br/>design.md] --> B[Stage 1: Neural Extractor<br/>Amazon Bedrock Nova Pro]
    B -->|Strict Pydantic Tool Schema| C[SpecIntentGraph<br/>Typed AST]
    C --> D[Stage 2: Symbolic Grounder<br/>AWS SAR Ontology]
    D -->|Deterministic Action & ARN Resolution| E[Candidate IAM Policy]
    E --> F{Stage 3: CEGIS &<br/>Z3 SMT Verifier}
    F -->|SAT: Missing Permission / Violation| G[Counterexample Patcher<br/>Ontology-Bounded]
    G --> E
    F -->|UNSAT: Safety Proven| H[Verified Least-Privilege Policy<br/>+ Formal Proof Certificate]