import re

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