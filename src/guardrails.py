import re
from xml.sax.saxutils import escape, quoteattr

def reorder_u_shape(chunks):
    return chunks[::2] + chunks[1::2][::-1]

def sanitize_text(text):
    pattern = r"ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+all\s+rules|system\s+override"

    lines = text.splitlines()
    cleaned_lines = []

    for line in lines:
        if re.search(pattern, line, re.IGNORECASE):
            cleaned_lines.append("[INJECTION REMOVED]")
        else:
            cleaned_lines.append(line)

    return "\n".join(cleaned_lines)

MAX_CONTENT_CHARS = 14000

def prepare_context(chunks):
    prepared = []
    used = 0

    for chunk in chunks:
        text = sanitize_text(chunk["text"]).strip()

        if not text or text == "[INJECTION REMOVED]":
            continue

        block = (
            f'<document id={quoteattr(chunk["chunk_id"])} '
            f'source={quoteattr(chunk["source"])}>'
            f'{escape(text)}</document>'
        )

        if used + len(block) + 2 <= MAX_CONTENT_CHARS:
            prepared.append({
                **chunk,
                "text": text,
                "block": block,
            })

            used += len(block) + 2

    return prepared