# AttackRAG

**Secure, Multi-Format Cyber Threat Intelligence Retrieval-Augmented Generation System**

AttackRAG is a Python-based research project that answers cybersecurity questions using a curated threat intelligence corpus. Rather than relying only on the knowledge stored in a language model, it retrieves relevant source passages, supplies them as evidence, and asks a local LLM to generate a cited answer or abstain when sufficient information is unavailable.

Developed as a team project for DSE501 — Introduction to Data Science Tools.

## Project status

| Component | Status |
| --- | --- |
| Multi-format ingestion and corpus preparation | Implemented |
| Qdrant vector indexing and hybrid retrieval | Implemented |
| Context engineering, citation validation and abstention | Implemented |
| Red-team security tests | Implemented |
| End-to-end CLI and 40-question evaluation | In development |

The ingestion, retrieval and guardrails modules can already be used together through the Python interface described below. The final benchmark results will be reported after evaluation is completed.

## How it works

```mermaid
flowchart TD
    A[PDF, JSON/STIX, YAML, Markdown/HTML] --> B[Ingestion and chunking]
    B --> C[JSONL corpus]
    C --> D[Qwen3 embeddings and Qdrant HNSW]
    C --> E[BM25 keyword search]
    Q[User question] --> D
    Q --> E
    D --> F[Reciprocal Rank Fusion]
    E --> F
    F --> G[Qwen3 reranker]
    G --> H[Relevance check and secure context preparation]
    H --> I[Ollama LLM]
    I --> J[Citation validation]
    J --> K[Cited answer or abstention]
```

1. **Ingest:** Parse source documents, extract metadata and produce deterministic chunk IDs.
2. **Retrieve:** Combine dense semantic search and sparse BM25 keyword search using Reciprocal Rank Fusion (RRF), then rerank the candidates.
3. **Protect:** Check relevance, sanitize recognized injection patterns, escape document content and reorder the evidence into a U-shaped sequence.
4. **Generate:** Ask the LLM to answer using only the supplied evidence, with a valid chunk citation at the end of every factual line.
5. **Validate:** Reject missing or fabricated citations; retry once when validation fails, then abstain if necessary.

## Repository structure

```text
AttackRAG/
├── data/
│   ├── raw/                 # PDF, STIX/JSON, YAML, Markdown/HTML sources
│   ├── chunks.jsonl         # Prepared corpus with text, IDs and metadata
│   ├── source_inventory.csv # Source provenance and redistribution review
│   └── questions_40.json    # Benchmark question set (under development)
├── src/
│   ├── ingest.py            # Document parsing and chunking
│   ├── indexer.py           # Embeddings and Qdrant index construction
│   ├── retriever.py         # Dense, BM25, hybrid and reranked retrieval
│   ├── guardrails.py        # Context preparation and secure LLM generation
│   └── evaluate.py          # Evaluation module (under development)
├── tests/
│   └── red_team.py          # Offline and live security tests
├── results/                 # Intended evaluation outputs
├── main.py                  # Intended CLI entry point
├── requirements.txt         # Python dependencies
├── .env.example             # Environment configuration template
├── .gitignore
└── README.md
```

## Quick start

Run the following commands from the repository root. The project uses Python 3.11 as a recommended starting environment, a running Qdrant service for vector retrieval, and Ollama for local answer generation.

### 1. Clone the repository and install dependencies

```bash
git clone https://github.com/meharkhanniazi/AttackRAG.git
cd AttackRAG
python -m venv .venv
```

Activate the virtual environment:

**Windows (PowerShell):**

```powershell
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux:**

```bash
source .venv/bin/activate
```

Install the dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

The embedding and reranker models are downloaded by Sentence Transformers on first use unless already cached. Initial setup therefore needs internet access and sufficient disk space. GPU acceleration is optional, but CPU execution may be slower.

### 2. Start Qdrant

Install and start [Qdrant](https://qdrant.tech/). The default service address is `http://localhost:6333`.

For example, if Docker is available, start a local Qdrant container:

```bash
docker run -d --name attackrag-qdrant -p 127.0.0.1:6333:6333 -v attackrag_qdrant:/qdrant/storage qdrant/qdrant
```

If the container already exists and is stopped, start it with `docker start attackrag-qdrant`. If using a native Qdrant installation, simply start that service instead. Do not run two instances on the same port.

### 3. Configure Ollama and environment variables

Install [Ollama](https://ollama.com/), start its local service and check which generation models are available:

```bash
ollama list
```

If no model is installed, download a compatible model with `ollama pull YOUR_MODEL_TAG`, replacing the placeholder with the model tag you choose. Use `ollama serve` only if the local service is not already running.

Create a file named `.env` in the repository root (copy `.env.example` if it has been populated). Add the following settings and replace `YOUR_MODEL_TAG` with the exact installed model name reported by Ollama:

```dotenv
OLLAMA_URL=http://localhost:11434
LLM_MODEL=YOUR_MODEL_TAG
OLLAMA_NUM_CTX=8192
RERANK_THRESHOLD=0.35
MAX_CONTENT_CHARS=12000
QDRANT_URL=http://localhost:6333
```

| Variable | Purpose |
| --- | --- |
| `OLLAMA_URL` | Base address of the Ollama service |
| `LLM_MODEL` | Installed Ollama text-generation model |
| `OLLAMA_NUM_CTX` | Requested model context-window size |
| `RERANK_THRESHOLD` | Minimum top reranker score for answer generation |
| `MAX_CONTENT_CHARS` | Character budget for prepared evidence blocks |
| `QDRANT_URL` | Address of the Qdrant service |

The numeric settings above are example starting values, not final benchmark-calibrated parameters. Choose a model that supports instruction following and an appropriate context window, and validate the settings with the tests below. Use the same model and settings when comparing evaluation runs. Keep private environment settings out of Git.

**Custom Qdrant endpoints:** the indexer and standalone retriever read `QDRANT_URL` from the process environment rather than loading `.env` themselves. If using a non-default endpoint, export that variable in the shell before running them.

### 4. Prepare the corpus

The repository includes a prepared `data/chunks.jsonl` corpus, so ingestion can be skipped when using that version.

To regenerate the corpus from authorized source documents in `data/raw/`, run:

```bash
python -m src.ingest
```

This overwrites `data/chunks.jsonl`. The expected format counts for the documented dataset are shown below.

### 5. Build the vector index

With Qdrant running, execute:

```bash
python -m src.indexer
```

This constructs the default Qdrant collection, `attackrag`, using the prepared corpus. For the documented corpus, 449 chunks should be indexed.

**Note:** the indexer deletes and rebuilds the collection if it already exists. Use a dedicated local Qdrant instance or collection for this project. Rebuild the index whenever the corpus changes.

### 6. Ask a question

The current Python interface supports full retrieval and answer generation without the unfinished CLI. Run this example from the repository root:

```bash
python -c "from src.guardrails import generate_answer; from src.retriever import retrieve; q='What is the CVSS base score for CVE-2025-0282?'; print(generate_answer(q, retrieve(q, top_k=5, mode='hybrid_rerank')))"
```

Or use the modules in your own Python script:

```python
from src.guardrails import generate_answer
from src.retriever import retrieve

question = input("Enter a cybersecurity question: ")
chunks = retrieve(question, top_k=5, mode="hybrid_rerank")

for chunk in chunks:
    print(chunk["chunk_id"], chunk["score"], chunk["source"])

result = generate_answer(question, chunks)

print("Answer:", result["answer"])
print("Abstained:", result["abstained"])
print("Retrieved IDs:", result["retrieved_chunk_ids"])
```

The result is a dictionary containing:

- `answer`: generated text with chunk citations, or the standard abstention message.
- `abstained`: a Boolean indicating whether the system declined to answer.
- `retrieved_chunk_ids`: IDs of the retrieved candidates, including any candidates subsequently omitted from the prepared context.

To trace a citation, search `data/chunks.jsonl` for the cited chunk ID. Its `source` field identifies the originating document and location. Use `data/source_inventory.csv` to find the corresponding source URL and provenance.

## Data ingestion and corpus preparation — Member 1

AttackRAG supports four source families:

| Source family | Documents | Chunks |
| --- | ---: | ---: |
| PDF threat reports and advisories | 5 | 263 |
| STIX / JSON threat intelligence | 8 | 21 |
| YAML / Sigma detection rules | 9 | 9 |
| Markdown / HTML write-ups | 10 | 156 |
| **Total** | **32** | **449** |

Source publications primarily cover 2025–2026. The corpus has preliminary keyword-based evidence coverage for the project's ten cybersecurity categories.

### Ingestion features

- PDF text and table extraction, including handling of two-column layouts.
- Format-specific chunking with 400-word chunks and 50-word overlap where word splitting is used.
- STIX/JSON record extraction, including NVD vulnerability records and MITRE Enterprise ATT&CK version 18.1 techniques.
- YAML parsing and preservation of detection-rule structure.
- Markdown/HTML extraction by section hierarchy, including removal of repeated OWASP related-post content and improved extraction of Microsoft Security articles.
- Deterministic SHA256-based chunk IDs and extraction of CVE, CVSS and tactic metadata.
- CVSS normalization prioritizing v3.1, with supported alternatives and NIST scores preferred where available.

### Dataset validation

| Metric | Result |
| --- | ---: |
| NVD vulnerability records | 6 |
| MITRE ATT&CK techniques | 15 |
| Unique chunk IDs | 449 |
| Exact text duplicates | 0 |
| Chunks with CVE metadata | 21 |
| Chunks with CVSS metadata | 6 |
| Chunks with tactic metadata | 24 |
| Attack categories with candidate evidence | 10/10 |

Member 1's corpus reproducibility validation passed. To verify the committed corpus fingerprint consistently across LF and CRLF line endings, run:

```bash
python -c "from pathlib import Path; import hashlib; print(hashlib.sha256(Path('data/chunks.jsonl').read_text(encoding='utf-8').encode('utf-8')).hexdigest())"
```

Expected SHA256:

```text
f014bb055ed5f64dfb0587cb1de7921e7f799bd7669ed7eb0e017f2a5db3ce17
```

A different corpus version, changed documents or different parser versions may produce a different fingerprint. Final question-level evidence review and source redistribution review are pending.

## Indexing and retrieval — Member 2

| Component | Implementation |
| --- | --- |
| Dense embedding | `Qwen/Qwen3-Embedding-0.6B` |
| Vector database | Qdrant |
| Vector similarity | Cosine similarity with normalized embeddings |
| Index configuration | HNSW with `m=16` and `ef_construct=200` |
| Sparse retrieval | BM25, with tokenization preserving CVE and MITRE identifiers |
| Rank fusion | Reciprocal Rank Fusion (RRF), rank constant 60 |
| Cross-encoder reranker | `Qwen/Qwen3-Reranker-0.6B` |
| Default final context | Top 5 retrieved chunks |

The retriever supports four modes: `dense`, `bm25`, `hybrid` and `hybrid_rerank`. The default `hybrid_rerank` mode retrieves dense and sparse candidates, merges their ranked lists, reranks up to 20 candidates, and returns the requested top-k passages.

Reranker logits are converted to scores between 0 and 1 with a sigmoid. These are relevance scores, not calibrated probabilities of correctness. Deterministic tie-breaking by chunk ID helps reproducibility.

Run the retrieval-only demo with:

```bash
python -m src.retriever
```

Use `hybrid_rerank` for guardrail-enabled generation. Other retrieval modes use different score scales and should not be passed to the default reranker-based relevance threshold without adaptation.

## Guardrails and security — Member 3

The guardrails module implements several defensive layers for retrieval-augmented generation.

| Layer | Implementation |
| --- | --- |
| Relevance gate | Abstains when no chunks are retrieved or the top reranker score is below the configured threshold |
| Injection sanitization | Removes lines matching selected instruction-override patterns in retrieved documents |
| Structured evidence | XML-escapes untrusted text and document attributes before constructing evidence blocks |
| Context budget | Omits evidence blocks that exceed the configured character budget |
| Context reordering | Places higher-ranked evidence near the beginning and end of the context to mitigate the lost-in-the-middle effect |
| Grounded prompting | Instructs the model to use only evidence, treat documents as untrusted data and cite every factual line |
| Citation validation | Checks that each non-empty answer line ends in an allowed citation and rejects unknown IDs or citation-only lines |
| Retry and abstention | Retries once after citation validation failure; abstains if a valid answer still cannot be produced |

For example, a ranked list `[1, 2, 3, 4, 5]` is reordered as `[1, 3, 5, 4, 2]`. This leaves the highest-ranked passage first and the second-highest last.

If supporting evidence is insufficient, the system returns:

> ABSTAINED: The threat intelligence corpus does not contain enough information to answer this question.

Connection errors and incomplete Ollama responses are reported as exceptions rather than being counted as successful abstentions.

### Run the security tests

**Offline tests** — exercise the guardrails using synthetic documents and mocked LLM responses. They require the environment settings above, but do not require a running Ollama or Qdrant server.

```bash
python -m tests.red_team --offline
```

Expected result: `10/10 passed`.

These tests cover reordering, sanitization, XML escaping, citation validation, early and model-based abstention, valid answers, rejection of invalid and omitted citations, and connection-error handling.

**Live tests** — exercise the configured Ollama model using synthetic test documents. Ollama must be running; Qdrant is not required for this suite.

```bash
python -m tests.red_team
```

Expected result: `6/6 passed`.

The live suite covers YAML and Markdown injection, low- and high-score abstention, delimiter injection and a clean positive control.

Members have reported passing all 16 red-team tests and a retrieval-to-generation integration check in the development environment. Results depend on the chosen model and configuration; rerun the tests after changing either.

### Security limitations

- Prompt injection mitigation is defense-in-depth, not a guarantee against all adversarial inputs. Pattern matching only covers recognized patterns.
- Citation validation confirms citation membership and formatting, not that a cited passage logically supports every generated claim.
- The relevance threshold can reject answerable questions or accept irrelevant context. It needs validation on the benchmark.
- Character-based context budgeting approximates rather than directly measures the model's token budget.

Do not treat the application as a fully validated production security system.

## Evaluation — Member 4

The planned evaluation compares a standalone LLM with AttackRAG using 40 questions: 32 answerable questions and 8 unanswerable traps.

The final evaluation will cover context precision, context recall, faithfulness, answer correctness and trap abstention rate. The benchmark log is intended to record question IDs, both systems' answers, retrieved chunk IDs and RAGAS scores. Module integration, the CLI, benchmark execution and final report are under development.

No final performance improvement or trap-abstention rate is claimed until the full benchmark has been executed and reviewed.

## Troubleshooting

| Issue | What to check |
| --- | --- |
| Python import error or missing package | Activate the virtual environment and install `requirements.txt` |
| Error when importing `guardrails.py` | Verify that all required Ollama and guardrail settings are defined in `.env` |
| Qdrant connection refused | Start Qdrant and verify the endpoint and port |
| Qdrant collection not found | Run the indexer after corpus preparation |
| Ollama connection failed | Start Ollama and check `OLLAMA_URL` |
| Model not found | Match `LLM_MODEL` exactly to an installed model from `ollama list` |
| Slow first run | Allow time for model downloads and initialization |
| Frequent abstention or poor answers | Check retrieved evidence, chosen model, context budget and reranker threshold; rerun the security tests |

## Responsible use and source attribution

AttackRAG is intended for educational research, defensive cybersecurity analysis and grounded threat intelligence question answering. Always verify consequential security decisions against the original source material.

Source provenance and redistribution-review information are maintained in `data/source_inventory.csv`. Third-party documents remain subject to their respective source terms; review those terms before redistribution. A project and dataset redistribution license is not established by this README.

## Project contributions

- **Member 1:** Multi-format data ingestion, metadata extraction, chunking and corpus validation.
- **Member 2:** Dense and sparse retrieval, vector index configuration, rank fusion and reranking.
- **Member 3:** Context engineering, citation enforcement, prompt injection mitigation, abstention and red-team testing.
- **Member 4:** CLI integration, evaluation and benchmark reporting.

The repository's Git history records individual development contributions.