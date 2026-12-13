"""Keep reusable prompt evidence readable through the bounded metadata tool."""
import hashlib
import json
from pathlib import Path

from .output_budget import OutputBudget, find_budget, write_text


INLINE_BYTES = 32 * 1024
CHUNK_BYTES = 10 * 1024
CHUNK_LINES = 400
MAX_INDEXED_BYTES = 32 * 1024 * 1024


def context_sections(run_dir, name, sections, *, focus=(), prefer_index=False):
    """Inline small inputs or index complete sections in an immutable run file.

    Chunk sizes include JSON escaping because the broker wraps file reads in JSON.
    A single oversized line cannot be retrieved by that tool, so retain it inline.
    """
    lines, chunks, foreground = [], [], []
    readable = True
    for label, content in sections:
        text = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False, indent=2)
        if label in focus:
            foreground.append(label + '\n' + text.rstrip('\n') + '\n')
        lines.append(label + '\n')
        start, size = len(lines) + 1, 0
        for line in text.splitlines():
            cost = len(json.dumps(line, ensure_ascii=False).encode())
            readable = readable and cost <= CHUNK_BYTES
            if size and (size + cost > CHUNK_BYTES or len(lines) - start + 1 >= CHUNK_LINES):
                chunks.append({'section': label, 'start': start, 'end': len(lines)})
                start, size = len(lines) + 1, 0
            lines.append(line + '\n')
            size += cost
        if size:
            chunks.append({'section': label, 'start': start, 'end': len(lines)})
    body = ''.join(lines)
    encoded = body.encode()
    if not readable or (not prefer_index and len(encoded) <= INLINE_BYTES) or len(encoded) > MAX_INDEXED_BYTES:
        return body
    digest = hashlib.sha256(encoded).hexdigest()
    path = Path(run_dir).resolve() / f'{name}-{digest}.txt'
    selected = ''.join(foreground)
    index = ('Complete evidence is indexed below. Read each needed range with aosp_read_file. '
            'Retrieve related sections when checking dependencies. The index uses run-file line '
            'numbers; source citations must retain the original revision, path and source lines. '
            'Unread sections cannot establish absence. All sections remain available in a new session.\n'
            + json.dumps({'path': str(path), 'sha256': digest, 'sections': chunks}, ensure_ascii=False))
    if len(index.encode()) + len(selected.encode()) >= len(encoded):
        return body
    if not path.is_file() or path.is_symlink() or path.read_bytes() != encoded:
        budget = find_budget(path)
        while budget is not None:
            state = budget.data()
            if state['normal_limit'] - state['normal_reserved'] < len(encoded) or state['exhausted']:
                return body
            budget = OutputBudget(state['parent_root']) if state.get('parent_root') else None
        try:
            write_text(path, body)
        except OSError:
            return body
    return selected + index
