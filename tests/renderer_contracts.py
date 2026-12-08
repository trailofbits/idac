"""Typed projections of user-visible fields in the CLI text response schemas."""

from idac.cli.renderers import TEXT_RENDERERS


def list_targets(text: str) -> str:
    return TEXT_RENDERERS["list_targets"]([{"record_id": text}])


def database_info(text: str) -> str:
    return TEXT_RENDERERS["database_info"]({"module": text})


def segment_list(text: str) -> str:
    return TEXT_RENDERERS["segment_list"]([{"name": text}])


def doctor(text: str) -> str:
    return TEXT_RENDERERS["doctor"]({"checks": [{"summary": text}]})


def function_list(text: str) -> str:
    return TEXT_RENDERERS["function_list"]([{"name": text}])


def function_show(text: str) -> str:
    return TEXT_RENDERERS["function_show"]({"name": text})


def function_frame(text: str) -> str:
    return TEXT_RENDERERS["function_frame"]({"members": [{"name": text}]})


def function_stackvars(text: str) -> str:
    return TEXT_RENDERERS["function_stackvars"]({"stackvars": [{"name": text}]})


def function_callers(text: str) -> str:
    return TEXT_RENDERERS["function_callers"]({"edges": [{"caller": text}]})


def function_callees(text: str) -> str:
    return TEXT_RENDERERS["function_callees"]({"edges": [{"callee": text}]})


def decompile_bulk(text: str) -> str:
    return TEXT_RENDERERS["decompile_bulk"]({"out_file": text})


def decompile(text: str) -> str:
    return TEXT_RENDERERS["decompile"]({"text": text})


def xrefs(text: str) -> str:
    return TEXT_RENDERERS["xrefs"]([{"function": text}])


def strings(text: str) -> str:
    return TEXT_RENDERERS["strings"]([{"text": text}])


def imports(text: str) -> str:
    return TEXT_RENDERERS["imports"]([{"entries": [{"name": text}]}])


def search_bytes(text: str) -> str:
    return TEXT_RENDERERS["search_bytes"]({"pattern": text})


def comment_get(text: str) -> str:
    return TEXT_RENDERERS["comment_get"]({"comment": text})


def bookmark_get(text: str) -> str:
    return TEXT_RENDERERS["bookmark_get"]({"present": True, "comment": text})


def local_list(text: str) -> str:
    return TEXT_RENDERERS["local_list"]({"locals": [{"local_id": text}]})


def type_list(text: str) -> str:
    return TEXT_RENDERERS["type_list"]([{"name": text}])


def class_list(text: str) -> str:
    return TEXT_RENDERERS["class_list"]([{"name": text}])


def class_candidates(text: str) -> str:
    return TEXT_RENDERERS["class_candidates"]([{"name": text}])


def class_hierarchy(text: str) -> str:
    return TEXT_RENDERERS["class_hierarchy"]({"ancestors": [text]})


def class_fields(text: str) -> str:
    return TEXT_RENDERERS["class_fields"]({"fields": [{"name": text}]})


def class_vtable(text: str) -> str:
    return TEXT_RENDERERS["class_vtable"]({"vtable_type": text})


def type_show(text: str) -> str:
    return TEXT_RENDERERS["type_show"]({"name": text})


def type_declare(text: str) -> str:
    return TEXT_RENDERERS["type_declare"]({"diagnostics": [{"message": text}]})


def proto_check(text: str) -> str:
    return TEXT_RENDERERS["proto_check"]({"diagnostics": [text]})


def python_exec(text: str) -> str:
    return TEXT_RENDERERS["python_exec"]({"stdout": text})
