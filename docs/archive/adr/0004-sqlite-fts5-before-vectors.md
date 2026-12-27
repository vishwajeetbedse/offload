# ADR-0004: SQLite FTS5 Lexical Retrieval Before Vector Databases

- **Status:** Proposed
- **Date:** 2026-12-27
- **Related:** [requirements.md](../requirements.md) · [architecture.md](../architecture.md) · [ADR-0001](./0001-python-sqlite-ollama.md)

## Context

Offload explains Windows storage locations, risk labels, catches, and official migration methods using a curated local knowledge base (both with and without Ollama installed). That requires fast, offline, deterministic retrieval of relevant documentation cards.

Many AI-enabled tools default immediately to embedding models and dedicated vector databases. For a local Windows desktop utility whose curated knowledge base will likely contain dozens to a few hundred structured documents full of exact technical terms (`WinSxS`, `OLLAMA_MODELS`, `PIP_CACHE_DIR`, `hiberfil.sys`, `SHSetKnownFolderPath`, `ERROR_NOT_SAME_DEVICE`), adding embeddings up front carries significant complexity, download size, and latency cost.

## Decision

Use **SQLite FTS5** (lexical full-text search with BM25 ranking and `porter unicode61` tokenization) stored directly inside Offload's existing SQLite database as the retrieval engine for Milestone 0 through early releases.

Combine exact rule/slug/keyword lookups (`rule_id`, `recipe_id`, path pattern tags) with FTS5 queries so deterministic explanations always retrieve exact, traceable citations with zero embedding model required.

## Alternatives Considered

- **Embedded vector DB + local embedding model (e.g., Chroma/LanceDB + ONNX/Ollama embeddings):**
  - *Pros:* Better semantic recall for heavily paraphrased natural-language questions (e.g., *"why is my computer out of room after using AI tools"*).
  - *Cons:* Adds tens or hundreds of megabytes of dependencies/weights, extra build/packaging risk with PyInstaller, higher RAM/CPU use, non-deterministic similarity drift, and poorer precision on exact Windows paths/identifiers unless paired with lexical search anyway.
- **Naive substring / regex scan over markdown files:**
  - *Pros:* Zero indexing step.
  - *Cons:* Poor ranking quality, no stemming/BM25, and slower as the knowledge base grows.

## Consequences

### Positive
- Zero extra dependencies, zero embedding model downloads, and negligible installer footprint.
- Exact technical identifiers (`WinSxS`, `pip`, `pagefile.sys`, env var names) match reliably with predictable, debuggable rankings.
- Fast offline latency (well within the NFR-9 initial target of ≤ 50 ms).
- Single backup/atomic database alongside snapshots and journal; works identically with no LLM installed.

### Negative / Trade-offs
- Weaker recall for vague or synonymous everyday phrasing that shares no keywords with KB doc titles/bodies/keywords.
- Requires thoughtful curation of plain-language `keywords` / synonym lists inside KB docs.

## Safety & License Impact

- **Safety:** Deterministic, auditable retrieval with explicit `doc_id` provenance and `content_sha256` checks. No risk of embedding-index poisoning from user files because **user file contents are never indexed into the KB FTS5 table** (mitigates indirect prompt injection, **SR-7**).
- **License:** SQLite FTS5 is part of SQLite (Public Domain), fully compatible with Apache-2.0.

## Revisit Triggers

- Knowledge base evaluation tests (Milestone 3+) demonstrate poor top-k recall (> 20% miss rate) on realistic non-technical user questions even after keyword/synonym curation.
- The curated knowledge base grows well past ~1,000–2,000 documents where hybrid search (FTS5 + lightweight local embeddings) offers measurable gains.
- An optional hybrid/vector plugin can be layered behind the `retrieval` module interface without changing `rules`, `recipes`, or `explainer` contracts.
