# AttackRAG
Secure, Multi-Format Cyber Threat Intelligence Retrieval-Augmented Generation System

## Member 1: Data Ingestion and Corpus Preparation

### Final Dataset Statistics

| Metric | Result |
|---|---:|
| Source documents | 32 |
| Total chunks | 449 |
| PDF documents | 5 |
| STIX/JSON documents | 8 |
| YAML documents | 9 |
| Markdown/HTML documents | 10 |
| PDF chunks | 263 |
| STIX/JSON chunks | 21 |
| YAML chunks | 9 |
| Markdown/HTML chunks | 156 |
| NVD vulnerability records | 6 |
| MITRE ATT&CK techniques | 15 |
| Unique chunk IDs | 449 |
| Exact text duplicates | 0 |
| Chunks with CVE metadata | 21 |
| Chunks with CVSS metadata | 6 |
| Chunks with tactic metadata | 24 |
| Attack categories with candidate evidence | 10/10 |
| Ingestion code length | 119 lines |
| Reproducibility validation | Passed |

### Dataset Preparation

- Multi-format parsing for PDF, STIX/JSON,
  Sigma YAML and Markdown/HTML.
- Format-specific chunking and content cleaning.
- Deterministic SHA256-based chunk identifiers.
- Extraction of CVE, CVSS and MITRE tactic metadata.
- Removal of repeated OWASP related-post content.
- Improved extraction of Microsoft Security articles.
- MITRE Enterprise ATT&CK version 18.1.
- Source publication period: 2025–2026.

### CVSS Normalization

CVSS v3.1 is preferred, followed by supported
alternative versions. Within the selected version,
NIST scores are preferred when available.

### Reproduction

Install the required dependencies:

```bash
python -m pip install -r requirements.txt
```

After obtaining the original source documents
and placing them in their respective raw folders,
generate the corpus:

```bash
python src/ingest.py
```

Verify the dataset fingerprint:

```bash
shasum -a 256 data/chunks.jsonl
```

Expected SHA256:

f014bb055ed5f64dfb0587cb1de7921e7f799bd7669ed7eb0e017f2a5db3ce17

### Validation Status

The corpus contains 449 unique chunks with no
exact text duplicates.

All ten attack categories have preliminary
keyword-based evidence coverage.

Final benchmark evidence review and source
redistribution review are pending.