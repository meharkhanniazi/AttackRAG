import json
import os
from qdrant_client import QdrantClient
from qdrant_client.models import (
    Distance,
    HnswConfigDiff,
    PayloadSchemaType,
    PointStruct,
    VectorParams,
)
from sentence_transformers import SentenceTransformer

EMBED_MODEL = "Qwen/Qwen3-Embedding-0.6B"


def load_chunks(chunks_path="data/chunks.jsonl"):
    with open(chunks_path, "r", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def build_index(chunks_path="data/chunks.jsonl", collection_name="attackrag"):
    chunks = load_chunks(chunks_path)
    print(f"Loaded {len(chunks)} chunks. Encoding with {EMBED_MODEL}...")

    model = SentenceTransformer(EMBED_MODEL)
    texts = [c["text"] for c in chunks]
    vectors = model.encode(texts, batch_size=16, normalize_embeddings=True, show_progress_bar=True)
    dim = vectors.shape[1]

    client = QdrantClient(url=os.getenv("QDRANT_URL", "http://localhost:6333"))
    if client.collection_exists(collection_name):
        client.delete_collection(collection_name)

    # Explicit HNSW + Cosine config for oral-defense auditability
    client.create_collection(
        collection_name=collection_name,
        vectors_config=VectorParams(size=dim, distance=Distance.COSINE),
        hnsw_config=HnswConfigDiff(m=16, ef_construct=200),
    )

    client.create_payload_index(collection_name, "format", PayloadSchemaType.KEYWORD)
    client.create_payload_index(collection_name, "metadata.cve_id", PayloadSchemaType.KEYWORD)
    client.create_payload_index(collection_name, "metadata.cvss", PayloadSchemaType.FLOAT)

    points = [
        PointStruct(id=i, vector=vectors[i].tolist(), payload=chunk)
        for i, chunk in enumerate(chunks)
    ]
    for start in range(0, len(points), 64):
        client.upsert(collection_name=collection_name, points=points[start : start + 64], wait=True)

    print(f"Indexed {len(points)} chunks into Qdrant collection '{collection_name}' (dim={dim}).")
    return len(points)


if __name__ == "__main__":
    build_index()