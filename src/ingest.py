import hashlib
import json
import re
from collections import Counter
from pathlib import Path
import pymupdf
import yaml

def split_words(text, size=400, overlap=50):
    words = text.split()
    for i in range(0, len(words), size - overlap):
        yield " ".join(words[i:i + size])
        if i + size >= len(words):
            break

def add_chunk(chunks, path, fmt, location, text, cvss=None, tactic=None):
    text = text.strip()
    if len(text) < 40 or (fmt in ("pdf", "md") and ", table " not in location and len(text.split()) < 12):
        return
    cve = re.search(r"\bCVE-\d{4}-\d{4,7}\b", text, re.I)
    score = re.search(r"\bCVSS(?:\s*v?\d\.\d)?(?:\s+base)?(?:\s+score)?\s*[:=]?\s*(\d+(?:\.\d+)?)", text, re.I)
    if score and score[1] in ("2.0", "3.0", "3.1", "4.0") and "score" not in score[0].lower() and not re.search(r"[:=]", score[0]):
        score = None  # Avoid mistaking a version for a severity.
    cvss = float(cvss) if cvss is not None else float(score[1]) if score else None
    if cvss is not None and not 0 <= cvss <= 10:
        cvss = None
    key = f"{fmt}|{path.name}|{location}|{text}"
    chunk_id = f"{fmt}_{hashlib.sha256(key.encode()).hexdigest()[:20]}"
    chunks.append({"chunk_id": chunk_id, "text": text, "source": f"{path.name} ({location})",
                   "format": fmt, "metadata": {"cve_id": cve[0].upper() if cve else None,
                                                "cvss": cvss, "tactic": tactic or None}})

def parse_pdf(path, chunks):
    with pymupdf.open(path) as doc:
        for n, page in enumerate(doc, 1):
            tables = page.find_tables().tables
            blocks = [b for b in page.get_text("blocks", sort=True) if b[6] == 0
                      and not any(pymupdf.Rect(b[:4]).intersects(t.bbox) for t in tables)]
            mid = page.rect.width / 2
            left = [b for b in blocks if b[2] <= mid]
            right = [b for b in blocks if b[0] >= mid]
            if left and right and len(left) + len(right) == len(blocks):
                blocks = left + right
            if not blocks and not tables:
                print(f"Warning: no extractable content in {path.name}, page {n}")
            for i, text in enumerate(split_words("\n".join(b[4] for b in blocks)), 1):
                add_chunk(chunks, path, "pdf", f"Page {n}, part {i}", text)
            for i, table in enumerate(tables, 1):
                text = "\n".join(" | ".join(str(c or "") for c in row) for row in table.extract())
                add_chunk(chunks, path, "pdf", f"Page {n}, table {i}", text)

def parse_stix(path, chunks):
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    records = data if isinstance(data, list) else data.get("objects", data.get("vulnerabilities", [data]))
    for i, item in enumerate(records):
        if item.get("revoked") or item.get("x_mitre_deprecated"):
            continue
        item = item.get("cve", item)
        if item.get("type") and item["type"] not in ("attack-pattern", "vulnerability"):
            continue
        descriptions = " ".join(d["value"] for d in item.get("descriptions", []) if d.get("lang") == "en")
        text = " ".join(str(item.get(k, "")) for k in ("id", "cveID", "name", "description", "shortDescription", "requiredAction"))
        text += " " + " ".join([r["external_id"] for r in item.get("external_references", []) if r.get("source_name") == "mitre-attack" and r.get("external_id")] + [descriptions])
        metrics = item.get("metrics", {})
        values = next((metrics[k] for k in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2") if metrics.get(k)), [])
        primary = next((v for v in values if v.get("source") == 'nvd@nist.gov'), next((v for v in values if v.get("type") == "Primary"), values[0] if values else {}))
        score = primary.get("cvssData", {}).get("baseScore")
        text += f"\nCVSS base score: {score}" if score is not None else ""
        phases = item.get("kill_chain_phases", [])
        tactic = phases[0].get("phase_name", "").lower() if phases else None
        add_chunk(chunks, path, "stix", f"Record {i + 1}", text, score, tactic)

def parse_yaml(path, chunks):
    for i, rule in enumerate(yaml.safe_load_all(path.read_text(encoding="utf-8-sig")), 1):
        if not isinstance(rule, dict):
            continue
        tactic = next((tag[7:].lower().replace("_", "-") for tag in rule.get("tags", [])
                       if isinstance(tag, str) and tag.startswith("attack.") and not re.match(r"attack\.t\d", tag)), None)
        add_chunk(chunks, path, "yaml", f"Rule {i}", yaml.safe_dump(rule, sort_keys=False), tactic=tactic)

def parse_md(path, chunks):
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() in (".html", ".htm"):
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(text, "html.parser")
        for tag in soup.select("script, style, nav, footer, aside, .xpro-post-grid-wrapper"):
            tag.decompose()
        for tag in soup.select("h1, h2, h3, h4, h5, h6"):
            tag.replace_with("\n" + "#" * int(tag.name[1]) + " " + tag.get_text(" ", strip=True) + "\n")
        text = (soup.select_one(".entry-content") or soup.find("article") or soup.find("main") or soup).get_text("\n", strip=True)
    headings = []
    for i, part in enumerate(re.split(r"(?m)^(#{1,6}\s+[^\n]+)\s*$", text)):
        if re.match(r"^#{1,6}\s+", part):
            level = len(part) - len(part.lstrip("#"))
            headings = [(n, title) for n, title in headings if n < level]
            headings.append((level, part.lstrip("# ").strip()))
            continue
        section = " > ".join(title for _, title in headings) or "Introduction"
        pieces = split_words(part) if len(part.split()) > 450 else [part]
        for j, piece in enumerate(pieces, 1):
            if piece.strip():
                add_chunk(chunks, path, "md", f"Section {section}, {i}.{j}", section + "\n" + piece)

def run_ingestion(raw_dir="data/raw", out_path="data/chunks.jsonl"):
    chunks = []
    parsers = {"pdf": (parse_pdf, {".pdf"}), "stix": (parse_stix, {".json"}), "yaml": (parse_yaml, {".yaml", ".yml"}), "md": (parse_md, {".md", ".html", ".htm"})}
    for fmt, (parser, extensions) in parsers.items():
        for path in sorted((Path(raw_dir) / fmt).rglob("*")):
            if path.is_file() and path.suffix.lower() in extensions:
                parser(path, chunks)
    if not chunks:
        raise ValueError("No usable chunks found. Add real source documents first.")
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    Path(out_path).write_text("".join(json.dumps(c, ensure_ascii=False) + "\n" for c in chunks), encoding="utf-8")
    print(dict(Counter(c["format"] for c in chunks)))
    return chunks

if __name__ == "__main__":
    run_ingestion()
