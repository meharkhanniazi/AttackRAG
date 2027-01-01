import json
import os
import re
import torch
from qdrant_client import QdrantClient
from rank_bm25 import BM25Okapi
from sentence_transformers import CrossEncoder, SentenceTransformer

EMBED_MODEL = "Qwen/Qwen3-Embedding-0.6B"
RERANK_MODEL = "Qwen/Qwen3-Reranker-0.6B"

_cache = {}


def tokenize(text):
    # Keep CVE-YYYY-NNNN and MITRE TXXXX.XXX intact as single tokens
    raw = re.findall(r"[a-zA-Z0-9._-]+", text.lower())
    tokens = []
    for tok in raw:
        tokens.append(tok)
        if tok.startswith("attack."):  # Also index Sigma tags like attack.t1078.004 as t1078.004
            tokens.append(tok[7:])
    return tokens


def _get_resources(chunks_path="data/chunks.jsonl"):
    if "embedder" not in _cache:
        _cache["embedder"] = SentenceTransformer(EMBED_MODEL)
        _cache["reranker"] = CrossEncoder(RERANK_MODEL,
                                            prompts={"query": "Given a cybersecurity query, retrieve only passages that explicitly answer the exact CVE, product, threat actor, or technique requested."}, 
                                            default_prompt_name="query",
                                            )
        _cache["client"] = QdrantClient(url=os.getenv("QDRANT_URL", "http://localhost:6333"))
    if _cache.get("chunks_path") != chunks_path:
        with open(chunks_path, "r", encoding="utf-8") as f:
            chunks = [json.loads(line) for line in f if line.strip()]
        _cache["chunks"] = chunks
        _cache["bm25"] = BM25Okapi([tokenize(c["text"]) for c in chunks])
        _cache["chunks_path"] = chunks_path
    return _cache


def retrieve(
    query,
    top_k=5,
    mode="hybrid_rerank",
    collection_name="attackrag",
    chunks_path="data/chunks.jsonl",
):
    res = _get_resources(chunks_path)
    dense_hits, bm25_hits = [], []

    if mode in ("dense", "hybrid", "hybrid_rerank"):
        q_vec = res["embedder"].encode(query, prompt_name="query", normalize_embeddings=True).tolist()
        points = res["client"].query_points(collection_name=collection_name, query=q_vec, limit=25).points
        dense_hits = [{**p.payload, "score": float(p.score)} for p in points]

    if mode in ("bm25", "hybrid", "hybrid_rerank"):
        scores = res["bm25"].get_scores(tokenize(query))
        top_idx = sorted(range(len(scores)), key=lambda i: (-scores[i], res["chunks"][i]["chunk_id"]))[:25]
        bm25_hits = [{**res["chunks"][i], "score": float(scores[i])} for i in top_idx if scores[i] > 0]

    if mode == "dense":
        results = dense_hits
    elif mode == "bm25":
        results = bm25_hits
    else:
        # Reciprocal Rank Fusion (k=60) merges dense and BM25 without fragile score scaling
        rrf_scores, by_id = {}, {}
        for hit_list in (dense_hits, bm25_hits):
            for rank, item in enumerate(hit_list, start=1):
                cid = item["chunk_id"]
                by_id[cid] = item
                rrf_scores[cid] = rrf_scores.get(cid, 0.0) + 1.0 / (60 + rank)
        candidates = [{**by_id[cid], "score": rrf_scores[cid]} for cid in rrf_scores]
        candidates.sort(key=lambda c: (-round(c["score"], 6), c["chunk_id"]))
        results = candidates[:20]

        if mode == "hybrid_rerank" and results:
            pairs = [(query, c["text"]) for c in results]
            logits = res["reranker"].predict(pairs, batch_size=8)
            # Qwen3-Reranker outputs log-odds logits; sigmoid converts them to 0.0-1.0 probabilities
            probs = torch.sigmoid(torch.atleast_1d(torch.tensor(logits, dtype=torch.float32))).tolist()
            for item, prob in zip(results, probs):
                item["score"] = float(prob)

    # Deterministic tie-breaking ensures reproducible chunk IDs in live demo spot-checks
    results.sort(key=lambda c: (-round(c["score"], 6), c["chunk_id"]))
    return results[:top_k]


if __name__ == "__main__":
    test_queries = [
        "What is the CVSS score and patched version for CVE-2025-0282?",
        "How does T1078.004 abuse cloud accounts and what AWS CloudTrail fields detect login without MFA?",
        "Which non-default TCP port does Salt Typhoon enable for sshd_operns on Cisco IOS XR?",
        "What is the CISA KEV deadline for CVE-2025-99999 in Apache Kafka?",  # Trap query
    ]
    for q in test_queries:
        print(f"\nQUERY: {q}")
        for r in retrieve(q, top_k=3):
            print(f"  {r['score']:.4f} | {r['chunk_id']} | {r['source']}")