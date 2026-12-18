"""Read GNU-style response arguments and flag state without executing commands."""
from __future__ import annotations

import hashlib
import shlex


def inspect_command(argv, read_response):
    if not isinstance(argv, (list, tuple)) or not argv or not all(isinstance(s, str) and s and "\0" not in s for s in argv):
        raise ValueError("Link argv must be a nonempty string array")
    responses, errors = [], []

    def expand(tokens, active=()):
        result = []
        for token in tokens:
            if not token.startswith("@") or token == "@":
                result.append(token); continue
            name = token[1:]
            if name in active or len(active) >= 16:
                errors.append({"code": "response-cycle-or-depth", "argument": token}); continue
            try:
                raw, provenance = read_response(name)
                parts = shlex.split(raw.decode("utf-8"), comments=False, posix=True)
                responses.append({"argument": token, "sha256": hashlib.sha256(raw).hexdigest(),
                                  "size": len(raw), "tokens": parts, **provenance})
                result.extend(expand(parts, (*active, name)))
            except (OSError, ValueError, UnicodeError) as error:
                errors.append({"code": "response-unavailable", "argument": token, "message": str(error)})
        return result

    # Driver responses can themselves contain -Wl/-Xlinker. Forwarded response
    # arguments are expanded in the same recorded linker cwd, not the rsp dir.
    expanded_driver = expand(list(argv))
    forwarded, index = [], 0
    while index < len(expanded_driver):
        token = expanded_driver[index]
        if token.startswith("-Wl,"):
            forwarded.extend(token[4:].split(","))
        elif token == "-Xlinker" and index + 1 < len(expanded_driver):
            index += 1; forwarded.append(expanded_driver[index])
        else:
            forwarded.append(token)
        index += 1
    expanded = expand(forwarded)
    state = {"whole_archive": None, "as_needed": None, "gc_sections": None}
    history, stack, outputs, maps = [], [], [], []
    switches = {"--whole-archive": ("whole_archive", True), "--no-whole-archive": ("whole_archive", False),
                "--as-needed": ("as_needed", True), "--no-as-needed": ("as_needed", False),
                "--gc-sections": ("gc_sections", True), "--no-gc-sections": ("gc_sections", False)}
    i = 1
    while i < len(expanded):
        token = expanded[i]
        if token in switches:
            key, value = switches[token]; state[key] = value
            history.append({"index": i, "flag": token, "state": dict(state)})
        elif token == "--push-state":
            stack.append({k: state[k] for k in ("whole_archive", "as_needed")})
            history.append({"index": i, "flag": token, "state": dict(state)})
        elif token == "--pop-state":
            if stack:
                state.update(stack.pop())
            else:
                errors.append({"code": "unbalanced-linker-state", "index": i})
            history.append({"index": i, "flag": token, "state": dict(state)})
        elif token in {"-Map", "--Map", "-o", "--output"}:
            if i + 1 < len(expanded):
                i += 1
                (maps if token in {"-Map", "--Map"} else outputs).append(expanded[i])
            else:
                errors.append({"code": "missing-linker-option-value", "flag": token})
        elif token.startswith(("-Map=", "--Map=")):
            maps.append(token.split("=", 1)[1])
        elif token.startswith("-Map") and len(token) > 4:
            maps.append(token[4:])
        elif token.startswith("--output="):
            outputs.append(token.split("=", 1)[1])
        elif token.startswith("-o") and len(token) > 2 and not token.startswith("-opt"):
            outputs.append(token[2:])
        i += 1
    if stack:
        errors.append({"code": "unbalanced-linker-state", "message": "Unclosed --push-state"})
    return {"argv": list(argv), "expanded_argv": expanded, "response_files": responses,
            "flag_history": history, "final_flag_state": state, "map_arguments": maps,
            "output_arguments": outputs, "errors": errors,
            "implicit_defaults": "unknown; only explicit flags are recorded"}
