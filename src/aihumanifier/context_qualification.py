"""Synthetic-only, local in-memory context qualification; never returns source."""
from __future__ import annotations
import hashlib
from .authorization import validate_request
from .asbe import extract_inventory_asbe, count_block_tokens
from .errors import ScopeError, InputError
from .security import check_deadline, check_memory_budget, CORE_MEMORY_LIMIT_BYTES

def qualify_context(inventory, request, repository, commit, *, deadline=None):
    scope = validate_request(request, repository, commit)
    config = request.get("synthetic_render_qualification")
    if not isinstance(config, dict) or set(config) != {"mode","path","start_byte","byte_budget"} or config["mode"] != "in_memory_metrics_only":
        raise ScopeError("explicit synthetic context qualification required")
    if inventory.authorization_scope_id != scope.scope_id or inventory.source_commit != scope.commit_id:
        raise ScopeError("inventory scope mismatch")
    path, start, budget = config["path"], config["start_byte"], config["byte_budget"]
    if not isinstance(path,str) or not scope.permits(path) or type(start) is not int or start<0 or type(budget) is not int or not 0<budget<=65536:
        raise ScopeError("invalid context selection")
    units = {u.path:u for u in inventory.units}
    if path not in units or len(units)!=len(inventory.units):
        raise ScopeError("selection unavailable")
    data = extract_inventory_asbe(inventory, deadline=deadline)
    if not data["coverage_verified_all"]:
        raise InputError("incomplete extraction")
    blocks = {}
    target = None
    for f in data["files"]:
        u = units[f["path"]]
        if not scope.permits(u.path) or f["source_sha256"] != hashlib.sha256(u.content).hexdigest() or u.sha256 != f["source_sha256"]:
            raise ScopeError("source integrity mismatch")
        for b in f["blocks"]:
            if b["block_id"] in blocks:
                raise InputError("duplicate block")
            blocks[b["block_id"]] = b
            if u.path == path and b["start_byte"] == start:
                if f["extraction_mode"] != "tree_sitter_ast" or b["kind"] == "trivia_or_gap":
                    raise InputError("native semantic target required")
                target = b
    if target is None or target["dependency_context"]["truncated"]:
        raise InputError("target or complete bounded dependencies unavailable")
    ids = {target["block_id"], *(d["block_id"] for d in target["dependency_context"]["nodes"])}
    chunks = []
    size = 0
    for bid in sorted(ids,key=lambda i:(blocks[i]["path"],blocks[i]["start_byte"])):
        check_deadline(deadline)
        check_memory_budget(CORE_MEMORY_LIMIT_BYTES)
        b = blocks[bid]
        u = units[b["path"]]
        s,e = b["start_byte"],b["end_byte"]
        if not 0<=s<e<=len(u.content):
            raise InputError("invalid range")
        chunk = u.content[s:e]
        if hashlib.sha256(chunk).hexdigest()!=b["content_sha256"]:
            raise InputError("block integrity mismatch")
        chunk.decode("utf-8",errors="strict")
        size += len(chunk) + bool(chunks)
        if size>budget:
            raise InputError("context byte budget exceeded")
        chunks.append(chunk)
    payload = b"\n".join(chunks)
    return {"qualification_mode":"synthetic_in_memory_metrics_only","selected_bytes":len(payload),
            "selected_blocks":len(chunks),"estimated_tokens":count_block_tokens(payload).estimated_tokens,
            "count_kind":"estimated","exact_tokens":None,"model_delivery":False}
