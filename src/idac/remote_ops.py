"""Self-contained IDA-side operations executed through ida-nexus.

This module is uploaded as one content-addressed RemoteModule source file.
It must not import the local idac package: an IDA process is not expected to
have idac installed. Request-specific state belongs to dispatch() and its
IdaRuntime instance; module globals contain immutable operation definitions.
"""

from __future__ import annotations

import contextlib
import importlib
import os
import re
import traceback
from collections import Counter, deque
from collections.abc import Callable, Collection, Generator, Iterable, Iterator, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, fields, is_dataclass, replace
from functools import cached_property, partial
from types import MappingProxyType, ModuleType
from typing import Any, Generic, Literal, NamedTuple, Never, NotRequired, Protocol, Required, TypedDict, TypeVar, final

# ---- Matching ----


Params = Mapping[str, object]
TextMatcher = Callable[[str], bool]


def _match_all(_text: str) -> bool:
    return True


def matcher_from_params(params: Params, *, strip: bool = False) -> TextMatcher:
    pattern = str(params.get("pattern") or "")
    if strip:
        pattern = pattern.strip()
    if not pattern:
        return _match_all
    return partial(
        text_matches, pattern=pattern, regex=bool(params.get("regex")), ignore_case=bool(params.get("ignore_case"))
    )


def text_matches(text: str, *, pattern: str, regex: bool = False, ignore_case: bool = False) -> bool:
    if not pattern:
        return True
    haystack = text
    needle = pattern
    if regex:
        flags = re.IGNORECASE if ignore_case else 0
        try:
            return re.search(needle, haystack, flags=flags) is not None
        except re.error as exc:
            raise ValueError(f"invalid regex pattern: {pattern}") from exc
    if ignore_case:
        haystack = haystack.lower()
        needle = needle.lower()
    return needle in haystack


# ---- Symbol classification ----


VTABLE_SYMBOL_PREFIXES = ("__ZTV", "_ZTV", "??_7")
RTTI_TYPEINFO_PREFIXES = ("__ZTI", "_ZTI")
RTTI_NAME_PREFIXES = ("__ZTS", "_ZTS")
RTTI_SYMBOL_PREFIXES = RTTI_TYPEINFO_PREFIXES + RTTI_NAME_PREFIXES


def is_vtable_symbol_name(name: str) -> bool:
    return (name or "").startswith(VTABLE_SYMBOL_PREFIXES)


SymbolKind = Literal["vtable_symbol", "typeinfo_symbol", "typeinfo_name_symbol", "function_symbol", "symbol"]


class NamedSymbol(TypedDict):
    name: str
    demangled: str | None
    address: str


class SymbolCandidate(NamedSymbol):
    kind: SymbolKind


def classify_symbol_kind(name: str, *, is_function: bool) -> SymbolKind:
    if is_vtable_symbol_name(name):
        return "vtable_symbol"
    if (name or "").startswith(RTTI_TYPEINFO_PREFIXES):
        return "typeinfo_symbol"
    if (name or "").startswith(RTTI_NAME_PREFIXES):
        return "typeinfo_name_symbol"
    if is_function:
        return "function_symbol"
    return "symbol"


# ---- Class recognition ----


def _class_vtable_member_type_name(runtime: IdaRuntime, tif) -> str | None:
    for member in runtime.udt_members(tif):
        member_name = member.name or ""
        if not (member.is_vftable() or member_name.startswith("_vptr$") or member_name == "__vftable"):
            continue
        name = runtime._member_pointed_name(member)
        if name:
            return name
    return None


def _candidate_class_names(class_name: str) -> set[str]:
    candidates = {class_name}
    if "__" in class_name:
        candidates.add(class_name.replace("__", "::"))
    if "::" in class_name:
        candidates.add(class_name.replace("::", "__"))
    return {item for item in candidates if item}


def _demangled_text_contains_class_name(text: str, class_name: str) -> bool:
    exact_pattern = f"(?<![A-Za-z0-9_:]){re.escape(class_name)}(?![A-Za-z0-9_:])"
    if re.search(exact_pattern, text) is not None:
        return True
    msvc_vftable_pattern = f"(?<![A-Za-z0-9_:]){re.escape(class_name)}(?=::`vftable')"
    return re.search(msvc_vftable_pattern, text) is not None


# ---- IDA runtime facade ----


class IdaOperationError(RuntimeError):
    """Raised for expected user-facing IDA lookup and operation failures."""


_RESTORE_FAILURE = ContextVar[BaseException | None]("idac_restore_failure", default=None)


XrefKind = Literal[
    "unknown", "offset", "write", "read", "text", "informational", "call", "jump", "flow", "code", "data"
]


@dataclass(frozen=True)
class XrefRecord:
    from_ea: int
    to_ea: int
    type: str
    kind: XrefKind
    user: bool


NamedTypeLookupKind = Literal["struct", "union", "enum"]
NamedTypeKind = NamedTypeLookupKind | Literal["function", "typedef", "pointer", "array", "type"]


class NamedTypeRow(TypedDict):
    name: str
    kind: NamedTypeKind
    decl: str


class ClassSummary(TypedDict):
    name: str
    kind: Literal["class"]
    size: int
    bases: list[str]
    vtable_type: str | None
    decl: str


class LocalTypeCandidate(TypedDict):
    name: str
    kind: Literal["local_type"]
    type_kind: NamedTypeKind
    decl: str


class StructMemberRow(TypedDict):
    index: int
    name: str | None
    offset_bits: int
    offset: int
    size_bits: int
    size: int | None
    type: str
    comment: str


class EnumMemberRow(TypedDict):
    index: int
    name: str | None
    value: int
    value_hex: str
    comment: str


@dataclass(frozen=True)
class SegmentRange:
    name: str
    start_ea: int
    end_ea: int


RECOVERABLE_IDA_ERRORS = (AttributeError, RuntimeError, OSError)


def is_recoverable_ida_error(exc: BaseException) -> bool:
    """Return whether an IDA exception should degrade gracefully."""
    return isinstance(exc, RECOVERABLE_IDA_ERRORS) and (not isinstance(exc, IdaOperationError))


@contextlib.contextmanager
def suppress_recoverable_ida_errors():
    """Suppress IDA API errors that are safe to treat as missing metadata."""
    try:
        yield
    except Exception as exc:
        if not is_recoverable_ida_error(exc):
            raise


@contextlib.contextmanager
def _restore_on_error(restore: Callable[[], None]) -> Generator[None, None, None]:
    """Restore a failed write and preserve the first cancellation."""
    try:
        yield
    except BaseException as primary:
        try:
            restore()
        except BaseException as restoration:
            _RESTORE_FAILURE.set(restoration)
            kept = restoration if isinstance(primary, Exception) else primary
            if restoration is primary:
                raise
            if isinstance(primary, Exception):
                if restoration.__cause__ is None:
                    raise restoration from primary
                other, detail = primary, "earlier failure"
            else:
                other, detail = restoration, "restoration also failed"
            kept.add_note(f"{detail}: {other!r}")
            if other.__cause__ is not None:
                kept.add_note(f"caused by: {other.__cause__!r}")
            for note in getattr(other, "__notes__", ()):
                kept.add_note(note)
            if kept is restoration:
                raise
        raise


@contextlib.contextmanager
def _restore_on_exit(restore: Callable[[bool], None]) -> Generator[None, None, None]:
    with _restore_on_error(partial(restore, True)):
        yield
    try:
        restore(False)
    except BaseException as exc:
        _RESTORE_FAILURE.set(exc)
        raise


@contextlib.contextmanager
def ida_undo_restore_point(
    runtime: IdaRuntime,
    *,
    action_name: str,
    label: str,
    unavailable_message: str,
    restore_error_message: str,
    restore_failure_message: str | None = None,
):
    """Create an IDA undo point and always restore it on exit."""
    ida_undo = runtime.ida_undo
    if not ida_undo.create_undo_point(action_name=action_name, label=label):
        raise IdaOperationError(unavailable_message)

    def undo(failed: bool) -> None:
        if not ida_undo.perform_undo():
            if failed and restore_failure_message:
                raise IdaOperationError(restore_failure_message)
            raise IdaOperationError(restore_error_message)

    with _restore_on_exit(undo):
        yield


def _ida_module(name: str) -> cached_property[ModuleType]:
    return cached_property(lambda _: importlib.import_module(name))


class IdaRuntime:
    """Small facade over imported IDA modules plus convenience helpers."""

    ida_auto = _ida_module("ida_auto")
    ida_bytes = _ida_module("ida_bytes")
    ida_dirtree = _ida_module("ida_dirtree")
    ida_entry = _ida_module("ida_entry")
    ida_frame = _ida_module("ida_frame")
    ida_funcs = _ida_module("ida_funcs")
    ida_hexrays = _ida_module("ida_hexrays")
    ida_ida = _ida_module("ida_ida")
    ida_idc = _ida_module("ida_idc")
    ida_idp = _ida_module("ida_idp")
    ida_kernwin = _ida_module("ida_kernwin")
    ida_lines = _ida_module("ida_lines")
    ida_loader = _ida_module("ida_loader")
    ida_moves = _ida_module("ida_moves")
    ida_nalt = _ida_module("ida_nalt")
    ida_name = _ida_module("ida_name")
    ida_range = _ida_module("ida_range")
    ida_segment = _ida_module("ida_segment")
    ida_srclang = _ida_module("ida_srclang")
    ida_strlist = _ida_module("ida_strlist")
    ida_typeinf = _ida_module("ida_typeinf")
    ida_ua = _ida_module("ida_ua")
    ida_undo = _ida_module("ida_undo")
    ida_xref = _ida_module("ida_xref")
    idaapi = _ida_module("idaapi")
    idautils = _ida_module("idautils")

    def udt_members(self, tif):
        """Return UDT members for ``tif`` or an empty iterable when unavailable."""
        udt = self.ida_typeinf.udt_type_data_t()
        return udt if tif.get_udt_details(udt) else ()

    def _member_pointed_name(self, member) -> str | None:
        pointed = member.type.get_pointed_object()
        if pointed is None:
            return None
        name = pointed.get_type_name() or self.tinfo_decl(pointed, multi=False)
        if name == "<unknown>":
            return None
        return name or None

    def resolve_address(self, identifier: str) -> int:
        """Resolve a user-supplied address or symbol to an effective address."""
        text = str(identifier).strip()
        if not text:
            raise IdaOperationError("address or identifier is required")
        ea = self.ida_kernwin.str2ea_ex(text, self.idaapi.BADADDR, self.ida_kernwin.S2EAOPT_NOCALC)
        if ea not in (None, self.idaapi.BADADDR):
            return ea
        raise IdaOperationError(f"symbol not found: {identifier}")

    @staticmethod
    def _lookup_text_variants(text: str) -> list[str]:
        rendered = str(text or "").strip()
        if not rendered:
            return []
        variants = [rendered]
        if "(" in rendered:
            short_name = rendered.split("(", 1)[0].strip()
            if short_name and short_name != rendered:
                variants.append(short_name)
        return variants

    def _demangled_lookup_texts(self, ea: int) -> list[str]:
        texts: list[str] = []
        short_flags = self.ida_name.GN_VISIBLE | self.ida_name.GN_DEMANGLED | self.ida_name.GN_SHORT
        long_flags = self.ida_name.GN_VISIBLE | self.ida_name.GN_DEMANGLED | self.ida_name.GN_LONG
        with suppress_recoverable_ida_errors():
            texts.extend(self._lookup_text_variants(self.ida_name.get_ea_name(ea, short_flags) or ""))
        with suppress_recoverable_ida_errors():
            texts.extend(self._lookup_text_variants(self.ida_name.get_ea_name(ea, long_flags) or ""))
        raw_name = ""
        with suppress_recoverable_ida_errors():
            raw_name = str(self.ida_name.get_name(ea) or "").strip()
        demangled_name = self.demangle_name(raw_name)
        texts.extend(self._lookup_text_variants(demangled_name or ""))
        return texts

    def _resolve_demangled_function_address(self, identifier: str) -> int | None:
        if not any(marker in str(identifier).strip() for marker in ("::", "(", "~", "operator")):
            return None
        query = str(identifier).strip()
        match_ea: int | None = None
        for ea in self.idautils.Functions():
            if query not in self._demangled_lookup_texts(ea):
                continue
            if match_ea is None:
                match_ea = ea
                continue
            if ea != match_ea:
                raise IdaOperationError(
                    f"multiple functions matched demangled name: {identifier}; "
                    "use a mangled name, full signature, or address"
                )
        return match_ea

    def resolve_function(self, identifier: str):
        """Resolve a function identifier and require that it names a function."""
        address_error: IdaOperationError | None = None
        try:
            ea = self.resolve_address(identifier)
        except IdaOperationError as exc:
            address_error = exc
            ea = None
        func = None if ea is None else self.ida_funcs.get_func(ea)
        if func is not None:
            return func
        demangled_ea = self._resolve_demangled_function_address(str(identifier))
        func = None if demangled_ea is None else self.ida_funcs.get_func(demangled_ea)
        if func is not None:
            return func
        if address_error is not None:
            raise address_error
        raise IdaOperationError(f"function not found: {identifier}")

    def function_name(self, ea: int) -> str:
        return self.ida_funcs.get_func_name(ea) or hex(ea)

    def display_function_name(self, ea: int, *, demangle: bool = False) -> str:
        name = self.function_name(ea)
        if not demangle:
            return name
        flags = self.ida_name.GN_VISIBLE | self.ida_name.GN_DEMANGLED | self.ida_name.GN_SHORT
        return self.ida_name.get_short_name(ea, flags) or name

    def function_identity(self, func) -> tuple[str, str]:
        ea = int(func.start_ea)
        return (self.function_name(ea), hex(ea))

    def function_ea(self, identifier: str) -> int:
        return self.resolve_function(identifier).start_ea

    def database_bounds(self) -> tuple[int, int]:
        return (self.ida_ida.inf_get_min_ea(), self.ida_ida.inf_get_max_ea())

    def iter_segments(self) -> tuple[SegmentRange, ...]:
        ida_segment = self.ida_segment
        rows: list[SegmentRange] = []
        segment_ea = ida_segment.get_first_segment_ea()
        while segment_ea != self.idaapi.BADADDR:
            info = ida_segment.segment_info_t()
            if not ida_segment.get_segment_info(info, segment_ea):
                raise IdaOperationError(f"failed to read segment information at {hex(segment_ea)}")
            start_ea = int(info.start_ea)
            end_ea = int(info.end_ea)
            name = ida_segment.get_segment_name(segment_ea, self.ida_name.GN_VISIBLE)
            rows.append(SegmentRange(name=name, start_ea=start_ea, end_ea=end_ea))
            next_ea = ida_segment.get_next_segment_ea(segment_ea)
            if next_ea == self.idaapi.BADADDR:
                break
            if next_ea <= segment_ea:
                raise IdaOperationError("segment enumeration did not advance")
            segment_ea = next_ea
        return tuple(rows)

    @staticmethod
    def _segment_selector_matches(name: str, selector: str) -> bool:
        name = str(name).strip()
        selector = str(selector).strip()
        prefix, _, suffix = name.partition(":")
        return bool(selector) and selector in (name, prefix, suffix)

    @staticmethod
    def ea_in_ranges(ea: int, ranges: tuple[SegmentRange, ...]) -> bool:
        return any(item.start_ea <= ea < item.end_ea for item in ranges)

    def resolve_segment_ranges(
        self,
        selector: str,
        *,
        start: str | None = None,
        end: str | None = None,
        require_bounds: bool = False,
        missing_message: str = "range requires both start and end addresses",
    ) -> tuple[SegmentRange, ...]:
        selector_text = str(selector).strip()
        if not selector_text:
            raise IdaOperationError("segment selector is required")
        all_segments = self.iter_segments()
        segments = tuple(item for item in all_segments if self._segment_selector_matches(item.name, selector_text))
        if not segments:
            prefixes = sorted({item.name.split(":", 1)[0] for item in all_segments})
            detail = ""
            if prefixes:
                shown = ", ".join(prefixes[:10])
                if len(prefixes) > 10:
                    shown += ", ..."
                detail = f"; available segments: {shown}"
            raise IdaOperationError(f"segment not found: {selector_text}{detail}")
        range_start, range_end = self.resolve_range(
            start=start,
            end=end,
            require_bounds=require_bounds,
            missing_message=missing_message,
        )
        clipped: list[SegmentRange] = []
        for item in segments:
            left = max(item.start_ea, range_start)
            right = min(item.end_ea, range_end)
            if left < right:
                clipped.append(SegmentRange(item.name, left, right))
        if not clipped:
            raise IdaOperationError(f"range does not overlap segment: {selector_text}")
        return tuple(clipped)

    @cached_property
    def _xref_types(self) -> dict[int, tuple[str, XrefKind]]:
        return {
            self.ida_xref.fl_U: ("Data_Unknown", "unknown"),
            self.ida_xref.dr_O: ("Data_Offset", "offset"),
            self.ida_xref.dr_W: ("Data_Write", "write"),
            self.ida_xref.dr_R: ("Data_Read", "read"),
            self.ida_xref.dr_T: ("Data_Text", "text"),
            self.ida_xref.dr_I: ("Data_Informational", "informational"),
            self.ida_xref.fl_CF: ("Code_Far_Call", "call"),
            self.ida_xref.fl_CN: ("Code_Near_Call", "call"),
            self.ida_xref.fl_JF: ("Code_Far_Jump", "jump"),
            self.ida_xref.fl_JN: ("Code_Near_Jump", "jump"),
            self.ida_xref.fl_F: ("Ordinary_Flow", "flow"),
        }

    def _normalize_xref(self, xref) -> XrefRecord:
        type_code = int(xref.type)
        type_name, kind = self._xref_types.get(type_code, (f"xref_{type_code}", "code" if xref.iscode else "data"))
        return XrefRecord(
            from_ea=int(xref.frm),
            to_ea=int(xref.to),
            type=type_name,
            kind=kind,
            user=bool(xref.user),
        )

    def xrefs_to(self, ea: int, *, flags: int | None = None) -> tuple[XrefRecord, ...]:
        block = self.ida_xref.xrefblk_t()
        resolved_flags = self.ida_xref.XREF_FLOW if flags is None else flags
        return tuple(self._normalize_xref(xref) for xref in block.refs_to(ea, resolved_flags))

    def xrefs_from(self, ea: int, *, flags: int | None = None) -> tuple[XrefRecord, ...]:
        block = self.ida_xref.xrefblk_t()
        resolved_flags = self.ida_xref.XREF_FLOW if flags is None else flags
        return tuple(self._normalize_xref(xref) for xref in block.refs_from(ea, resolved_flags))

    def resolve_range(
        self,
        *,
        start: str | None = None,
        end: str | None = None,
        require_bounds: bool = False,
        missing_message: str = "range requires both start and end addresses",
    ) -> tuple[int, int]:
        bounds_start, bounds_end = self.database_bounds()
        if require_bounds and (start is None or end is None):
            raise IdaOperationError(missing_message)
        range_start = bounds_start if start is None else self.resolve_address(start)
        range_end = bounds_end if end is None else self.resolve_address(end)
        for label, supplied, value in (("start", start, range_start), ("end", end, range_end)):
            if supplied is not None and not bounds_start <= value <= bounds_end:
                raise IdaOperationError(
                    f"range {label} {hex(value)} is outside database bounds {hex(bounds_start)}-{hex(bounds_end)}"
                )
        if range_end <= range_start:
            raise IdaOperationError("range end must be greater than the start")
        return (range_start, range_end)

    def compile_binpat(self, pattern: str, *, ea: int | None = None, radix: int = 16, strlit_encoding: int = -1):
        """Compile an IDA byte-pattern string without going through ``find_bytes``."""
        text = str(pattern or "").strip()
        if not text:
            raise IdaOperationError("byte pattern is required")
        compile_ea = self.database_bounds()[0] if ea is None else ea
        try:
            compiled = self.ida_bytes.compiled_binpat_vec_t.parse(compile_ea, text, radix, strlit_encoding)
        except Exception as exc:
            detail = str(exc).strip() or "unknown error"
            prefix = "Could not parse pattern: "
            if detail.startswith(prefix):
                detail = detail[len(prefix) :].strip() or "unknown error"
            raise IdaOperationError(f"invalid byte pattern: {detail}") from exc
        if len(compiled) == 0:
            raise IdaOperationError("invalid byte pattern")
        return compiled

    def require_hexrays(self):
        """Require a working Hex-Rays decompiler session."""
        ida_hexrays = self.ida_hexrays
        if not ida_hexrays.init_hexrays_plugin():
            raise IdaOperationError("Hex-Rays decompiler is unavailable")
        return ida_hexrays

    def get_named_type(self, name: str, *, kind: NamedTypeLookupKind | None = None):
        """Resolve a named type, optionally constraining the expected kind."""
        tif = self.ida_typeinf.tinfo_t()
        if kind is None:
            ok = tif.get_named_type(None, name)
        else:
            kind_code = {
                "struct": self.ida_typeinf.BTF_STRUCT,
                "union": self.ida_typeinf.BTF_UNION,
                "enum": self.ida_typeinf.BTF_ENUM,
            }[kind]
            ok = tif.get_named_type(self.ida_typeinf.get_idati(), name, kind_code, True, False)
        if not ok:
            raise IdaOperationError(f"type not found: {name}")
        return tif

    def find_named_type(self, name: str, *, kind: NamedTypeLookupKind | None = None):
        """Best-effort named type lookup that returns ``None`` on failure."""
        try:
            return self.get_named_type(name, kind=kind)
        except IdaOperationError:
            return None

    def get_struct_or_union(self, name: str):
        """Resolve a struct first, then fall back to a union of the same name."""
        tif = self.find_named_type(name, kind="struct")
        return tif if tif is not None else self.get_named_type(name, kind="union")

    def classify_tinfo(self, tif) -> NamedTypeKind:
        """Classify a ``tinfo_t`` into the coarse kinds used by the CLI."""
        if tif.is_struct():
            return "struct"
        if tif.is_union():
            return "union"
        if tif.is_enum():
            return "enum"
        if tif.is_func():
            return "function"
        if tif.is_typedef():
            return "typedef"
        if tif.is_ptr():
            return "pointer"
        if tif.is_array():
            return "array"
        return "type"

    def demangle_name(self, name: str) -> str | None:
        """Best-effort demangling that hides expected IDA failures."""
        text = (name or "").strip()
        if not text:
            return None
        with suppress_recoverable_ida_errors():
            if demangled := self.ida_name.demangle_name(text, 0):
                return demangled
        return None

    def tinfo_decl(self, tif, *, name: str | None = None, multi: bool = True) -> str:
        """Render a stable declaration string for a ``tinfo_t``."""
        type_name = name or tif.get_type_name() or ""
        with suppress_recoverable_ida_errors():
            flags = self.ida_typeinf.PRTYPE_TYPE | self.ida_typeinf.PRTYPE_DEF
            flags |= self.ida_typeinf.PRTYPE_MULTI if multi else self.ida_typeinf.PRTYPE_1LINE
            text = tif._print(type_name, flags)
            if text:
                return text
        with suppress_recoverable_ida_errors():
            text = tif.dstr()
            if text:
                return text
        return type_name or "<unknown>"

    def tinfo_members(self, tif) -> list[StructMemberRow]:
        """Return a normalized list of UDT member metadata."""
        members: list[StructMemberRow] = []
        for index, udm in enumerate(self.udt_members(tif)):
            offset_bits = int(udm.offset)
            size_bits = int(udm.size or 0)
            members.append(
                {
                    "index": index,
                    "name": None if udm.name is None else str(udm.name),
                    "offset_bits": offset_bits,
                    "offset": offset_bits // 8,
                    "size_bits": size_bits,
                    "size": size_bits // 8 if size_bits else None,
                    "type": self.tinfo_decl(udm.type, multi=False),
                    "comment": str(udm.cmt or ""),
                }
            )
        return members

    def enum_members(self, tif) -> list[EnumMemberRow]:
        """Return a normalized list of enum member metadata."""
        members: list[EnumMemberRow] = []
        for index, edm in enumerate(tif.iter_enum()):
            members.append(
                {
                    "index": index,
                    "name": None if edm.name is None else str(edm.name),
                    "value": int(edm.value),
                    "value_hex": hex(edm.value),
                    "comment": str(edm.cmt or ""),
                }
            )
        return members

    def list_named_types(
        self,
        *,
        matches: TextMatcher = _match_all,
        kinds: Collection[NamedTypeKind] | None = None,
    ) -> list[NamedTypeRow]:
        """List named local types, optionally filtered by substring and kind."""
        rows: list[NamedTypeRow] = []
        for tif in self.ida_typeinf.get_idati().named_types():
            name = tif.get_type_name() or ""
            kind = self.classify_tinfo(tif)
            if not matches(name):
                continue
            if kinds is not None and kind not in kinds:
                continue
            rows.append({"name": name, "kind": kind, "decl": self.tinfo_decl(tif, name=name, multi=False)})
        rows.sort(key=lambda item: (item["kind"], item["name"].lower()))
        return rows

    def _looks_like_vtable_type(self, tif) -> bool:
        with suppress_recoverable_ida_errors():
            if tif.is_vftable():
                return True
        name = tif.get_type_name() or ""
        if name.endswith("_vtbl"):
            return True
        decl = self.tinfo_decl(tif, name=name or None, multi=False)
        return decl.lstrip().startswith("struct /*VFT*/")

    def is_class_tinfo(self, tif) -> bool:
        if not tif.is_struct() or self._looks_like_vtable_type(tif):
            return False
        with suppress_recoverable_ida_errors():
            if tif.has_vftable():
                return True
        with suppress_recoverable_ida_errors():
            if tif.is_cpp_struct():
                return True
        decl = self.tinfo_decl(tif, name=tif.get_type_name() or None, multi=False)
        if "__cppobj" in decl:
            return True
        for member in self.udt_members(tif):
            member_name = member.name or ""
            if member.is_baseclass() or member.is_vftable():
                return True
            if member_name.startswith("_vptr$") or member_name == "__vftable":
                return True
        class_name = tif.get_type_name() or ""
        return bool(class_name and self.find_named_type(f"{class_name}_vtbl"))

    def class_base_names(self, tif) -> list[str]:
        bases: list[str] = []
        for member in self.udt_members(tif):
            if not member.is_baseclass():
                continue
            base_name = member.type.get_type_name() or member.type.dstr() or self.tinfo_decl(member.type, multi=False)
            if base_name:
                bases.append(base_name)
        return bases

    def class_vtable_type_name(self, tif) -> str | None:
        class_name = tif.get_type_name() or ""
        if vtable_name := _class_vtable_member_type_name(self, tif):
            return vtable_name
        guessed = f"{class_name}_vtbl" if class_name else ""
        if guessed and self.find_named_type(guessed):
            return guessed
        for base_name in self.class_base_names(tif):
            base_tif = self.find_named_type(base_name)
            if base_tif is None:
                continue
            if vtable_name := self.class_vtable_type_name(base_tif):
                return vtable_name
        return None

    def vtable_ea(self, tif) -> int | None:
        ida_typeinf = self.ida_typeinf
        idaapi = self.idaapi
        seen: set[int] = set()
        for ordinal in (tif.get_ordinal(), tif.get_final_ordinal()):
            if ordinal <= 0 or ordinal in seen:
                continue
            seen.add(ordinal)
            try:
                ea = ida_typeinf.get_vftable_ea(ordinal)
            except Exception as exc:
                if not is_recoverable_ida_error(exc):
                    raise
                continue
            if ea not in (0, idaapi.BADADDR):
                return ea
        return None

    def class_vtable_ea(self, tif) -> int | None:
        direct = self.vtable_ea(tif)
        if direct is not None:
            return direct
        vtable_name = self.class_vtable_type_name(tif)
        if not vtable_name:
            return None
        vtable_tif = self.find_named_type(vtable_name)
        if vtable_tif is None:
            return None
        return self.vtable_ea(vtable_tif)

    def class_runtime_vtable_identifier(self, tif, *, name: str | None = None) -> str | None:
        if (table_ea := self.class_vtable_ea(tif)) is not None:
            return hex(table_ea)
        class_name = name or tif.get_type_name() or ""
        if not class_name:
            return None
        symbol = self.find_vtable_symbol(class_name)
        return None if symbol is None else symbol["address"]

    def class_summary(self, tif, *, name: str | None = None, decl_multi: bool = False) -> ClassSummary:
        display_name = name or tif.get_type_name() or ""
        return {
            "name": display_name,
            "kind": "class",
            "size": tif.get_size(),
            "bases": self.class_base_names(tif),
            "vtable_type": self.class_vtable_type_name(tif),
            "decl": self.tinfo_decl(tif, name=display_name or None, multi=decl_multi),
        }

    def list_named_classes(
        self,
        *,
        matches: TextMatcher = _match_all,
    ) -> list[ClassSummary]:
        rows: list[ClassSummary] = []
        for tif in self.ida_typeinf.get_idati().named_types():
            if not self.is_class_tinfo(tif):
                continue
            row = self.class_summary(tif, decl_multi=False)
            if not matches(
                "\n".join(filter(None, (row["name"], row["decl"], " ".join(row["bases"]), row["vtable_type"])))
            ):
                continue
            rows.append(row)
        rows.sort(key=lambda item: item["name"].lower())
        return rows

    def iter_names(self):
        for ea, name in self.idautils.Names():
            yield (ea, name, self.demangle_name(name))

    def find_symbols(
        self,
        *,
        matches: TextMatcher = _match_all,
    ) -> list[SymbolCandidate]:
        rows: list[SymbolCandidate] = []
        for ea, name, demangled in self.iter_names():
            haystack = "\n".join(part for part in (name, demangled or "") if part)
            if not matches(haystack):
                continue
            rows.append(
                {
                    "address": hex(ea),
                    "name": name,
                    "demangled": demangled,
                    "kind": classify_symbol_kind(name, is_function=self.ida_funcs.get_func(ea) is not None),
                }
            )
        return rows

    def find_vtable_symbol(self, class_name: str) -> NamedSymbol | None:
        targets = _candidate_class_names(class_name)
        for ea, name, demangled in self.iter_names():
            if not is_vtable_symbol_name(name):
                continue
            demangled_text = demangled or ""
            if any(_demangled_text_contains_class_name(demangled_text, target) for target in targets):
                return {"address": hex(ea), "name": name, "demangled": demangled}
        return None

    def pointer_size(self) -> int:
        if self.ida_ida.inf_is_64bit():
            return 8
        if self.ida_ida.inf_is_32bit_exactly():
            return 4
        return 2

    def read_pointer(self, ea: int) -> int:
        width = self.pointer_size()
        if width == 8:
            return self.ida_bytes.get_qword(ea)
        if width == 4:
            return self.ida_bytes.get_wide_dword(ea)
        return self.ida_bytes.get_wide_word(ea)

    def vtable_slot(self, offset_bits: int) -> int:
        return offset_bits // (self.pointer_size() * 8)

    def pseudocode_text(self, cfunc) -> str:
        """Render Hex-Rays pseudocode as plain text."""
        lines: list[str] = []
        for item in cfunc.get_pseudocode():
            lines.append(_strip_tags(self, item.line).rstrip())
        return "\n".join(lines)


def _strip_tags(runtime: IdaRuntime, text: object) -> str:
    ida_lines = runtime.ida_lines
    return ida_lines.tag_remove(str(text or ""))


def _ea_text(runtime: IdaRuntime, ea: Any) -> str | None:
    idaapi = runtime.idaapi
    try:
        value = int(ea)
    except (TypeError, ValueError):
        return None
    if value == idaapi.BADADDR:
        return None
    return hex(value)


# ---- Parameter parsing ----


def parse_int_text(value: object, *, label: str, minimum: int | None = None) -> int:
    text = str(value).strip()
    if not text:
        raise ValueError(f"{label} is required")
    try:
        parsed = int(text, 0)
    except ValueError as exc:
        raise ValueError(f"{label} must be an integer") from exc
    if minimum is not None and parsed < minimum:
        raise ValueError(f"{label} must be greater than or equal to {minimum}")
    return parsed


def param_int(params: Params, key: str, *, label: str | None = None, minimum: int | None = None) -> int:
    name = key if label is None else label
    try:
        return parse_int_text(params.get(key), label=name, minimum=minimum)
    except ValueError as exc:
        raise IdaOperationError(str(exc)) from exc


def optional_param_int(params: Params, key: str, *, label: str | None = None, minimum: int | None = None) -> int | None:
    value = params.get(key)
    if value in (None, ""):
        return None
    return param_int(params, key, label=label, minimum=minimum)


def require_str(value: object, *, field: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise IdaOperationError(f"{field} is required")
    return text


def optional_str(value: object) -> str | None:
    return str(value or "").strip() or None


_type_declare_TypeAlias = TypedDict("_type_declare_TypeAlias", {"from": str, "to": str})


def _param_items(params: Params, key: str) -> Iterator[object]:
    # iter() validates the wire value here. Individual elements still need decoding.
    value: Any = params.get(key) or ()
    return iter(value)


def parse_aliases(raw_aliases: Iterable[object]) -> list[_type_declare_TypeAlias]:
    rows: list[_type_declare_TypeAlias] = []
    for item in raw_aliases:
        if isinstance(item, dict):
            src = str(item.get("from") or "").strip()
            dst = str(item.get("to") or "").strip()
            raw = f"{src}={dst}" if src or dst else ""
        else:
            raw = str(item).strip()
            source, _, destination = raw.partition("=")
            src, dst = source.strip(), destination.strip()
        if not src or not dst:
            text = raw or str(item)
            raise ValueError(f"invalid alias `{text}`; expected OLD=NEW")
        rows.append({"from": src, "to": dst})
    return rows


# ---- Operation definitions ----


JsonScalar = None | bool | int | float | str
JsonValue = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]


class DataclassModel(Protocol):
    @property
    def __dataclass_fields__(self) -> Mapping[str, object]: ...


OperationResult = JsonScalar | DataclassModel | Mapping[str, object] | tuple[object, ...] | list[Any]
RequestT = TypeVar("RequestT")
ResultT = TypeVar("ResultT")
PreviewRequestT = TypeVar("PreviewRequestT", contravariant=True)
SnapshotT = TypeVar("SnapshotT", bound=OperationResult)


def _no_params(_params: Params) -> None:
    return None


@dataclass(frozen=True)
class OperationContext:
    runtime: IdaRuntime
    preview: bool = False


@final
@dataclass(frozen=True)
class RuntimeParams(Generic[RequestT]):
    """Resolve a request against the current database once, before capture or mutation."""

    resolve: Callable[[IdaRuntime, Params], RequestT]


@dataclass(frozen=True)
class PreviewOutcome:
    result: OperationResult
    before: OperationResult
    after: OperationResult
    persisted: Literal[False] = False
    preview: Literal[True] = True
    preview_mode: Literal["rollback", "undo"] = "rollback"


class PreviewStrategy(Protocol[PreviewRequestT]):
    def run(
        self, context: OperationContext, name: str, request: PreviewRequestT, apply: Callable[[], OperationResult]
    ) -> PreviewOutcome: ...


@dataclass(frozen=True)
class UndoPreview(Generic[PreviewRequestT]):
    capture: Callable[[OperationContext, PreviewRequestT], OperationResult]
    cleanup: Callable[[OperationContext, PreviewRequestT], None] | None = None

    def run(
        self, context: OperationContext, name: str, request: PreviewRequestT, apply: Callable[[], OperationResult]
    ) -> PreviewOutcome:
        cleanup = self.cleanup
        with (
            _restore_on_exit(lambda _failed: cleanup(context, request)) if cleanup else contextlib.nullcontext(),
            ida_undo_restore_point(
                context.runtime,
                action_name=f"idac_preview_{name}",
                label=f"idac preview {name}",
                unavailable_message="preview is unavailable because IDA undo is disabled",
                restore_error_message=f"preview failed to restore changes via undo for {name}",
                restore_failure_message=f"preview failed and IDA could not restore changes via undo for {name}",
            ),
        ):
            before = self.capture(context, request)
            result = apply()
            after = self.capture(context, request)
        return PreviewOutcome(result=result, before=before, after=after, preview_mode="undo")


@dataclass(frozen=True)
class RollbackPreview(Generic[PreviewRequestT, SnapshotT]):
    capture: Callable[[OperationContext, PreviewRequestT], SnapshotT]
    rollback: Callable[[OperationContext, PreviewRequestT, SnapshotT], None]

    def run(
        self, context: OperationContext, name: str, request: PreviewRequestT, apply: Callable[[], OperationResult]
    ) -> PreviewOutcome:
        before = self.capture(context, request)
        with _restore_on_exit(lambda _failed: self.rollback(context, request, before)):
            result = apply()
            after = self.capture(context, request)
        return PreviewOutcome(result=result, before=before, after=after)


@dataclass(frozen=True)
class OperationSpec(Generic[RequestT]):
    name: str
    parse: Callable[[Params], RequestT] | RuntimeParams[RequestT]
    run: Callable[[OperationContext, RequestT], OperationResult]
    mutation: PreviewStrategy[RequestT] | Literal["no_preview"] | None = None
    unchanged: Callable[[RequestT], PreviewOutcome | None] | None = None

    def execute(self, context: OperationContext, params: Params) -> OperationResult:
        request = self.parse(params) if callable(self.parse) else self.parse.resolve(context.runtime, params)
        if (
            isinstance(self.mutation, UndoPreview)
            and self.unchanged is not None
            and (unchanged := self.unchanged(request)) is not None
        ):
            return unchanged if context.preview else unchanged.result
        if context.preview:
            if self.mutation is None or self.mutation == "no_preview":
                raise IdaOperationError("preview is not supported for this operation")
            return self.mutation.run(context, self.name, request, partial(self.run, context, request))
        if isinstance(self.mutation, UndoPreview):
            ida_undo = context.runtime.ida_undo
            if not ida_undo.create_undo_point(
                action_name=f"idac_{self.name}",
                label=f"idac {self.name}",
            ):
                raise IdaOperationError(f"{self.name} requires IDA undo support for atomic mutation")

            def undo_failed_write() -> None:
                try:
                    if not ida_undo.perform_undo():
                        raise IdaOperationError(f"{self.name} failed and IDA could not restore the mutation via undo")
                except BaseException as exc:
                    _RESTORE_FAILURE.set(exc)
                    raise

            with _restore_on_error(undo_failed_write):
                result = self.run(context, request)
            if isinstance(result, Mapping) and result.get("success") is False:
                undo_failed_write()
            return result
        return self.run(context, request)


# ---- Shared wire models ----


def payload_from_model(value: object) -> JsonValue:
    if value is None or isinstance(value, (str, int, float)):
        return value
    if is_dataclass(value) and (not isinstance(value, type)):
        return {
            field.name[:-1] if field.name.endswith("_") else field.name: payload_from_model(getattr(value, field.name))
            for field in fields(value)
        }
    if isinstance(value, (list, tuple)):
        return [payload_from_model(item) for item in value]
    if isinstance(value, Mapping):
        return {str(key): payload_from_model(item) for key, item in value.items()}
    raise TypeError(f"cannot encode {type(value).__name__} as an operation result")


# ---- Database operations ----


@dataclass(frozen=True)
class _database_DatabaseInfoResult:
    path: str
    database_path: str
    module: str
    processor: str
    bits: int
    base: str
    min_ea: str
    max_ea: str
    main_ea: str | None
    start_ea: str | None
    entry_ea: str | None


def _database_database_info(context: OperationContext, request: None) -> _database_DatabaseInfoResult:
    del request
    runtime = context.runtime
    ida_entry = runtime.ida_entry
    ida_ida = runtime.ida_ida
    ida_loader = runtime.ida_loader
    ida_nalt = runtime.ida_nalt
    idaapi = runtime.idaapi
    entry_ord = ida_entry.get_entry_ordinal(0)
    entry_ea = ida_entry.get_entry(entry_ord) if entry_ord != idaapi.BADADDR else idaapi.BADADDR
    main_ea = ida_ida.inf_get_main()
    start_ea = ida_ida.inf_get_start_ea()
    return _database_DatabaseInfoResult(
        path=ida_nalt.get_input_file_path() or "",
        database_path=ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or "",
        module=ida_nalt.get_root_filename() or "",
        processor=ida_ida.inf_get_procname(),
        bits=runtime.pointer_size() * 8,
        base=hex(ida_nalt.get_imagebase()),
        min_ea=hex(ida_ida.inf_get_min_ea()),
        max_ea=hex(ida_ida.inf_get_max_ea()),
        main_ea=None if main_ea == idaapi.BADADDR else hex(main_ea),
        start_ea=None if start_ea == idaapi.BADADDR else hex(start_ea),
        entry_ea=None if entry_ea == idaapi.BADADDR else hex(entry_ea),
    )


# ---- Segment operations ----


@dataclass(frozen=True)
class _segments_SegmentListEntry:
    name: str
    start: str
    end: str
    size: int


def _segments_parse_segment_list(params: Params) -> TextMatcher:
    if params.get("regex") and (pattern := str(params.get("pattern") or "")):
        try:
            re.compile(pattern)
        except re.error as exc:
            raise IdaOperationError(f"invalid segment regex: {exc}") from exc
    return matcher_from_params(params)


def _segments_segment_list(context: OperationContext, matches: TextMatcher) -> tuple[_segments_SegmentListEntry, ...]:
    rows: list[_segments_SegmentListEntry] = []
    for segment in context.runtime.iter_segments():
        if not matches(segment.name):
            continue
        rows.append(
            _segments_SegmentListEntry(
                name=segment.name,
                start=hex(segment.start_ea),
                end=hex(segment.end_ea),
                size=segment.end_ea - segment.start_ea,
            )
        )
    return tuple(rows)


# ---- Function operations ----


@dataclass(frozen=True)
class _functions_FunctionListRequest:
    matches: TextMatcher
    segment: str | None
    limit: int | None
    demangle: bool


@dataclass(frozen=True)
class _IdentifierRequest:
    identifier: str


@dataclass(frozen=True)
class _functions_DisasmRangeRequest:
    start: str
    end: str


@dataclass(frozen=True)
class _functions_DecompileRequest:
    identifier: str
    no_cache: bool


@dataclass(frozen=True)
class _functions_CtreeRequest:
    identifier: str
    level: str
    maturity: str


@dataclass(frozen=True)
class _functions_FunctionListEntry:
    name: str
    display_name: str
    render_name: str
    address: str
    section: str
    size: int


@dataclass(frozen=True)
class _functions_FunctionShowResult:
    name: str
    display_name: str
    address: str
    size: int
    prototype: str
    flags: str


@dataclass(frozen=True)
class _functions_FrameXref:
    address: str
    operand: int
    type: int
    access: str


@dataclass(frozen=True)
class _functions_FrameMember:
    index: int
    name: str
    offset: int
    end_offset: int
    size: int
    type: str
    kind: Literal["special", "arg", "local"]
    is_special: bool
    is_arg: bool
    fp_offset: int | None = None
    xrefs: tuple[_functions_FrameXref, ...] = ()
    xref_count: int | None = None


@dataclass(frozen=True)
class _functions_FunctionFrameResult:
    function: str
    address: str
    frame_size: int
    local_size: int
    saved_registers_size: int
    argument_size: int
    members: tuple[_functions_FrameMember, ...]


@dataclass(frozen=True)
class _functions_FunctionStackvarsResult:
    function: str
    address: str
    stackvars: tuple[_functions_FrameMember, ...]


@dataclass(frozen=True)
class _functions_CallerEdge:
    call_site: str
    caller: str
    caller_address: str


@dataclass(frozen=True)
class _functions_CalleeEdge:
    call_site: str
    callee: str
    callee_address: str


EdgeT = TypeVar("EdgeT", _functions_CallerEdge, _functions_CalleeEdge)


@dataclass(frozen=True)
class _functions_EdgesResult(Generic[EdgeT]):
    function: str
    address: str
    edges: tuple[EdgeT, ...]


@dataclass(frozen=True)
class _functions_TextResult:
    text: str


@dataclass(frozen=True)
class _functions_CtreeNode:
    kind: Literal["insn", "expr"]
    depth: int
    op: str
    ea: str | None
    text: str


@dataclass(frozen=True)
class _functions_CtreeResult:
    function: str
    address: str
    level: Literal["ctree"]
    nodes: tuple[_functions_CtreeNode, ...]
    text: str


@dataclass(frozen=True)
class _functions_MicrocodeResult:
    function: str
    address: str
    level: Literal["micro"]
    maturity: str
    lines: tuple[str, ...]
    text: str


def _functions_parse_function_list(params: Params) -> _functions_FunctionListRequest:
    return _functions_FunctionListRequest(
        matches=matcher_from_params(params),
        segment=optional_str(params.get("segment")),
        limit=optional_param_int(params, "limit", label="function list limit", minimum=1),
        demangle=bool(params.get("demangle")),
    )


def _functions_function_list(
    context: OperationContext, request: _functions_FunctionListRequest
) -> tuple[_functions_FunctionListEntry, ...]:
    runtime = context.runtime
    ranges = () if request.segment is None else runtime.resolve_segment_ranges(request.segment)
    rows: list[_functions_FunctionListEntry] = []
    for ea in runtime.idautils.Functions():
        if ranges and (not runtime.ea_in_ranges(ea, ranges)):
            continue
        name = runtime.function_name(ea)
        display_name = runtime.display_function_name(ea, demangle=True)
        match_name = display_name if request.demangle else name
        if not request.matches(match_name):
            continue
        func = runtime.ida_funcs.get_func(ea)
        rows.append(
            _functions_FunctionListEntry(
                name=name,
                display_name=display_name,
                render_name=match_name,
                address=hex(ea),
                section=runtime.ida_segment.get_segment_name(ea, runtime.ida_name.GN_VISIBLE),
                size=0 if func is None else runtime.ida_funcs.calc_func_size(func),
            )
        )
        if request.limit is not None and len(rows) >= request.limit:
            break
    return tuple(rows)


def _parse_identifier(params: Params) -> _IdentifierRequest:
    return _IdentifierRequest(identifier=require_str(params.get("identifier"), field="address or identifier"))


def _functions_parse_disasm_range(params: Params) -> _functions_DisasmRangeRequest:
    return _functions_DisasmRangeRequest(
        start=require_str(params.get("start"), field="range start"),
        end=require_str(params.get("end"), field="range end"),
    )


def _functions_function_show(context: OperationContext, request: _IdentifierRequest) -> _functions_FunctionShowResult:
    runtime = context.runtime
    func = runtime.resolve_function(request.identifier)
    ida_typeinf = runtime.ida_typeinf
    name, address = runtime.function_identity(func)
    ea = func.start_ea
    return _functions_FunctionShowResult(
        name=name,
        display_name=runtime.display_function_name(ea, demangle=True),
        address=address,
        size=runtime.ida_funcs.calc_func_size(func),
        prototype=ida_typeinf.print_type(ea, ida_typeinf.PRTYPE_1LINE) or "",
        flags=hex(func.flags),
    )


def _functions_inspect_frame(
    context: OperationContext, request: _IdentifierRequest, *, view: Literal["frame", "stackvars"]
) -> _functions_FunctionFrameResult | _functions_FunctionStackvarsResult:
    runtime = context.runtime
    func = runtime.resolve_function(request.identifier)
    name, address = runtime.function_identity(func)
    frame_tif = runtime.ida_typeinf.tinfo_t()
    if not frame_tif.get_func_frame(func):
        raise IdaOperationError(f"function has no frame: {address}")
    xref_names = {runtime.ida_xref.dr_R: "read", runtime.ida_xref.dr_W: "write"}
    members: list[_functions_FrameMember] = []
    for index, frame_udm in enumerate(frame_tif.iter_struct()):
        offset = frame_udm.begin() // 8
        end_offset = frame_udm.end() // 8
        tid = frame_tif.get_udm_tid(index)
        local_size = func.frsize
        saved_regs_size = func.frregs
        special_from_layout = local_size <= offset < local_size + saved_regs_size
        is_special = bool(runtime.ida_frame.is_special_frame_member(tid)) or special_from_layout
        if is_special and view == "stackvars":
            continue
        is_arg = not is_special and bool(runtime.ida_frame.is_funcarg_off(func, offset))
        xrefs: tuple[_functions_FrameXref, ...] = ()
        if view == "stackvars":
            xreflist = runtime.ida_frame.xreflist_t()
            runtime.ida_frame.build_stkvar_xrefs(xreflist, func, offset, end_offset)
            xref_rows: list[_functions_FrameXref] = []
            for item_index in range(xreflist.size()):
                item = xreflist[item_index]
                xref_rows.append(
                    _functions_FrameXref(
                        address=hex(item.ea),
                        operand=item.opnum,
                        type=item.type,
                        access=xref_names.get(item.type, "unknown"),
                    )
                )
            xrefs = tuple(xref_rows)
        members.append(
            _functions_FrameMember(
                index=index,
                name=str(frame_udm.name or f"<unnamed_{index}>"),
                offset=offset,
                end_offset=end_offset,
                size=max(0, end_offset - offset),
                type=runtime.tinfo_decl(frame_udm.type, multi=False),
                kind="special" if is_special else "arg" if is_arg else "local",
                is_special=is_special,
                is_arg=is_arg,
                fp_offset=None if is_special else runtime.ida_frame.soff_to_fpoff(func, offset),
                xrefs=xrefs,
                xref_count=len(xrefs) if view == "stackvars" else None,
            )
        )
    members.sort(key=lambda item: (item.offset, item.name.lower()))
    if view == "stackvars":
        return _functions_FunctionStackvarsResult(function=name, address=address, stackvars=tuple(members))
    return _functions_FunctionFrameResult(
        function=name,
        address=address,
        frame_size=frame_tif.get_size(),
        local_size=func.frsize,
        saved_registers_size=func.frregs,
        argument_size=func.argsize,
        members=tuple(members),
    )


def _functions_function_callers(
    context: OperationContext, request: _IdentifierRequest
) -> _functions_EdgesResult[_functions_CallerEdge]:
    runtime = context.runtime
    func = runtime.resolve_function(request.identifier)
    name, address = runtime.function_identity(func)
    rows: list[_functions_CallerEdge] = []
    seen: set[tuple[int, int]] = set()
    target_ea = func.start_ea
    flags = runtime.ida_xref.XREF_CODE | runtime.ida_xref.XREF_NOFLOW
    for ref in runtime.xrefs_to(target_ea, flags=flags):
        if ref.kind != "call":
            continue
        caller = runtime.ida_funcs.get_func(ref.from_ea)
        if caller is None:
            continue
        caller_ea = caller.start_ea
        key = (caller_ea, ref.from_ea)
        if key in seen:
            continue
        seen.add(key)
        rows.append(
            _functions_CallerEdge(
                call_site=hex(ref.from_ea), caller=runtime.function_name(caller_ea), caller_address=hex(caller_ea)
            )
        )
    rows.sort(key=lambda item: (item.caller.lower(), item.call_site))
    return _functions_EdgesResult(function=name, address=address, edges=tuple(rows))


def _functions_function_callees(
    context: OperationContext, request: _IdentifierRequest
) -> _functions_EdgesResult[_functions_CalleeEdge]:
    runtime = context.runtime
    func = runtime.resolve_function(request.identifier)
    name, address = runtime.function_identity(func)
    rows: list[_functions_CalleeEdge] = []
    seen: set[tuple[int, int]] = set()
    flags = runtime.ida_xref.XREF_CODE | runtime.ida_xref.XREF_NOFLOW
    for item in runtime.ida_funcs.func_item_iterator_t(func).code_items():
        for ref in runtime.xrefs_from(item, flags=flags):
            if ref.kind != "call":
                continue
            callee = runtime.ida_funcs.get_func(ref.to_ea)
            if callee is None:
                continue
            callee_ea = callee.start_ea
            key = (item, callee_ea)
            if key in seen:
                continue
            seen.add(key)
            rows.append(
                _functions_CalleeEdge(
                    call_site=hex(item), callee=runtime.function_name(callee_ea), callee_address=hex(callee_ea)
                )
            )
    rows.sort(key=lambda item: (item.callee.lower(), item.call_site))
    return _functions_EdgesResult(function=name, address=address, edges=tuple(rows))


def _functions_disasm(context: OperationContext, request: _IdentifierRequest) -> _functions_TextResult:
    runtime = context.runtime
    func_ea = runtime.function_ea(request.identifier)
    ida_lines = runtime.ida_lines
    lines = [
        f"{hex(ea)}: {_strip_tags(runtime, ida_lines.generate_disasm_line(ea, 0) or '')}"
        for ea in runtime.idautils.FuncItems(func_ea)
    ]
    return _functions_TextResult(text="\n".join(lines))


def _functions_disasm_range(context: OperationContext, request: _functions_DisasmRangeRequest) -> _functions_TextResult:
    runtime = context.runtime
    start_ea, end_ea = runtime.resolve_range(start=request.start, end=request.end, require_bounds=True)
    ida_lines = runtime.ida_lines
    flags = ida_lines.GENDSM_FORCE_CODE | ida_lines.GENDSM_REMOVE_TAGS
    lines: list[str] = []
    for ea in runtime.idautils.Heads(start_ea, end_ea):
        text = _strip_tags(runtime, ida_lines.generate_disasm_line(ea, flags) or "")
        if text:
            lines.append(f"{hex(ea)}: {text}")
    return _functions_TextResult(text="\n".join(lines))


def _functions_parse_decompile(params: Params) -> _functions_DecompileRequest:
    return _functions_DecompileRequest(
        identifier=require_str(params.get("identifier"), field="address or identifier"),
        no_cache=bool(params.get("no_cache")),
    )


def _functions_decompile(context: OperationContext, request: _functions_DecompileRequest) -> _functions_TextResult:
    runtime = context.runtime
    ida_hexrays = runtime.require_hexrays()
    ea = runtime.function_ea(request.identifier)
    flags = ida_hexrays.DECOMP_NO_CACHE if request.no_cache else 0
    cfunc = ida_hexrays.decompile(ea, None, flags) if flags else ida_hexrays.decompile(ea)
    if cfunc is None:
        raise IdaOperationError(f"failed to decompile function at {hex(ea)}")
    return _functions_TextResult(text=runtime.pseudocode_text(cfunc))


def _functions_parse_ctree(params: Params) -> _functions_CtreeRequest:
    return _functions_CtreeRequest(
        identifier=require_str(params.get("identifier"), field="address or identifier"),
        level=str(params.get("level") or "ctree").lower(),
        maturity=str(params.get("maturity") or "generated").lower(),
    )


def _functions_ctree_rows(runtime: IdaRuntime, cfunc) -> tuple[_functions_CtreeNode, ...]:
    ida_hexrays = runtime.require_hexrays()
    rows: list[_functions_CtreeNode] = []

    class Visitor(ida_hexrays.ctree_visitor_t):
        def __init__(self) -> None:
            super().__init__(ida_hexrays.CV_FAST | ida_hexrays.CV_PARENTS)

        def _append(self, kind: Literal["insn", "expr"], node) -> int:
            rows.append(
                _functions_CtreeNode(
                    kind=kind,
                    depth=max(0, len(self.parents) - 1),
                    op=node.opname,
                    ea=_ea_text(runtime, node.ea),
                    text=_strip_tags(runtime, node.print1(cfunc)),
                )
            )
            return 0

        def visit_insn(self, insn):
            return self._append("insn", insn)

        def visit_expr(self, expr):
            return self._append("expr", expr)

    visitor = Visitor()
    visitor.apply_to(cfunc.body, None)
    return tuple(rows)


def _functions_render_ctree_text(nodes: tuple[_functions_CtreeNode, ...]) -> str:
    return "\n".join(
        f"{'  ' * node.depth}{node.kind}:{node.op}"
        + (f" @{node.ea}" if node.ea else "")
        + (f"  {node.text}" if node.text else "")
        for node in nodes
    )


def _functions_maturity_value(runtime: IdaRuntime, name: str) -> int:
    ida_hexrays = runtime.require_hexrays()
    maturities = {
        "generated": ida_hexrays.MMAT_GENERATED,
        "preoptimized": ida_hexrays.MMAT_PREOPTIMIZED,
        "locopt": ida_hexrays.MMAT_LOCOPT,
        "calls": ida_hexrays.MMAT_CALLS,
        "glbopt1": ida_hexrays.MMAT_GLBOPT1,
        "glbopt2": ida_hexrays.MMAT_GLBOPT2,
        "glbopt3": ida_hexrays.MMAT_GLBOPT3,
        "lvars": ida_hexrays.MMAT_LVARS,
    }
    try:
        return maturities[name]
    except KeyError as exc:
        raise IdaOperationError(f"unsupported microcode maturity: {name}") from exc


def _functions_microcode_lines(runtime: IdaRuntime, func, maturity: str) -> tuple[str, ...]:
    ida_hexrays = runtime.require_hexrays()
    maturity_value = _functions_maturity_value(runtime, maturity)

    class Printer(ida_hexrays.vd_printer_t):
        def __init__(self) -> None:
            super().__init__()
            self.lines: list[str] = []

        def _print(self, indent, line):
            prefix = " " * int(indent or 0)
            rendered = _strip_tags(runtime, line).rstrip()
            self.lines.append(f"{prefix}{rendered}".rstrip())
            return 0

    mbr = ida_hexrays.mba_ranges_t(func)
    hf = ida_hexrays.hexrays_failure_t()
    mba = ida_hexrays.gen_microcode(
        mbr, hf, None, ida_hexrays.DECOMP_WARNINGS | ida_hexrays.DECOMP_NO_CACHE, maturity_value
    )
    if mba is None:
        raise IdaOperationError(f"failed to generate microcode: {hf.desc()}")
    printer = Printer()
    mba._print(printer)
    return tuple(line for line in printer.lines if line)


def _functions_ctree(
    context: OperationContext, request: _functions_CtreeRequest
) -> _functions_CtreeResult | _functions_MicrocodeResult:
    runtime = context.runtime
    func = runtime.resolve_function(request.identifier)
    name, address = runtime.function_identity(func)
    if request.level == "ctree":
        cfunc = runtime.require_hexrays().decompile(func.start_ea)
        if cfunc is None:
            raise IdaOperationError(f"failed to decompile function at {address}")
        nodes = _functions_ctree_rows(runtime, cfunc)
        return _functions_CtreeResult(
            function=name, address=address, level=request.level, nodes=nodes, text=_functions_render_ctree_text(nodes)
        )
    if request.level == "micro":
        lines = _functions_microcode_lines(runtime, func, request.maturity)
        return _functions_MicrocodeResult(
            function=name,
            address=address,
            level=request.level,
            maturity=request.maturity,
            lines=lines,
            text="\n".join(lines),
        )
    raise IdaOperationError(f"unsupported ctree level: {request.level}")


# ---- Search operations ----


_search_MEBIBYTE = 1024 * 1024
_search_MAX_DSC_STRING_SCAN_BYTES = 16 * _search_MEBIBYTE


@dataclass(frozen=True)
class _search_SearchBytesRequest:
    pattern: str
    segment: str
    start: str | None
    end: str | None
    limit: int


@dataclass(frozen=True)
class _search_SearchMatch:
    address: str


@dataclass(frozen=True)
class _search_SearchMatchInFunction:
    address: str
    function: str


@dataclass(frozen=True)
class _search_SearchBytesResult:
    pattern: str
    segment: str
    start: str
    end: str
    limit: int
    truncated: bool
    ranges: tuple[_search_SearchScopeRange, ...]
    results: tuple[_search_SearchMatch | _search_SearchMatchInFunction, ...]


@dataclass(frozen=True)
class _search_XrefRow:
    from_: str
    to: str
    type: str
    kind: XrefKind
    user: bool
    function: str | None = None


@dataclass(frozen=True)
class _search_StringsRequest:
    matches: TextMatcher
    scan: bool
    segment: str
    start: str | None
    end: str | None


@dataclass(frozen=True)
class _search_StringRow:
    address: str
    text: str


@dataclass(frozen=True)
class _search_StringListRow:
    address: str
    length: int
    type: str
    text: str


@dataclass(frozen=True)
class _search_SearchScopeRange:
    name: str
    start: str
    end: str


class _search_ImportEntry(TypedDict):
    address: str
    name: str
    ordinal: int
    display_name: NotRequired[str]


@dataclass(frozen=True)
class _search_ImportModule:
    module: str
    entries: tuple[_search_ImportEntry, ...]


def _search_parse_search_bytes(params: Params) -> _search_SearchBytesRequest:
    pattern = require_str(params.get("pattern"), field="byte pattern")
    segment = require_str(params.get("segment"), field="segment selector")
    start = optional_str(params.get("start"))
    end = optional_str(params.get("end"))
    limit = optional_param_int(params, "limit", label="search result limit", minimum=1) or 100
    return _search_SearchBytesRequest(pattern=pattern, segment=segment, start=start, end=end, limit=limit)


def _search_search_bytes(context: OperationContext, request: _search_SearchBytesRequest) -> _search_SearchBytesResult:
    runtime = context.runtime
    ida_bytes = runtime.ida_bytes
    idaapi = runtime.idaapi
    ranges = runtime.resolve_segment_ranges(request.segment, start=request.start, end=request.end, require_bounds=False)
    flags = ida_bytes.BIN_SEARCH_FORWARD | ida_bytes.BIN_SEARCH_NOBREAK | ida_bytes.BIN_SEARCH_NOSHOW
    compiled_pattern = runtime.compile_binpat(request.pattern, ea=ranges[0].start_ea)

    def matches() -> Iterator[int]:
        for scope in ranges:
            cursor = scope.start_ea
            while cursor < scope.end_ea:
                result = ida_bytes.bin_search(cursor, scope.end_ea, compiled_pattern, flags)
                address = int(result[0]) if isinstance(result, tuple) else int(result)
                if address == idaapi.BADADDR:
                    break
                yield address
                cursor = address + 1

    rows: list[_search_SearchMatch | _search_SearchMatchInFunction] = []
    for address in matches():
        if len(rows) == request.limit:
            truncated = True
            break
        func = runtime.ida_funcs.get_func(address)
        name = None if func is None else runtime.function_name(func.start_ea)
        if name:
            rows.append(_search_SearchMatchInFunction(address=hex(address), function=name))
        else:
            rows.append(_search_SearchMatch(address=hex(address)))
    else:
        truncated = False
    return _search_SearchBytesResult(
        pattern=request.pattern,
        segment=request.segment,
        start=hex(ranges[0].start_ea),
        end=hex(ranges[-1].end_ea),
        limit=request.limit,
        truncated=truncated,
        ranges=tuple(
            _search_SearchScopeRange(name=item.name, start=hex(item.start_ea), end=hex(item.end_ea)) for item in ranges
        ),
        results=tuple(rows),
    )


def _search_xrefs(context: OperationContext, request: _IdentifierRequest) -> tuple[_search_XrefRow, ...]:
    runtime = context.runtime
    ea = runtime.resolve_address(request.identifier)
    rows: dict[_search_XrefRow, None] = {}
    for flags in (runtime.ida_xref.XREF_FLOW, runtime.ida_xref.XREF_CODE, runtime.ida_xref.XREF_DATA):
        for ref in runtime.xrefs_to(ea, flags=flags):
            func = runtime.ida_funcs.get_func(ref.from_ea)
            row = _search_XrefRow(
                from_=hex(ref.from_ea),
                to=hex(ref.to_ea),
                type=ref.type,
                kind=ref.kind,
                user=ref.user,
                function=None if func is None else runtime.function_name(func.start_ea),
            )
            rows[row] = None
    return tuple(sorted(rows, key=lambda item: (item.kind, item.from_)))


def _search_parse_strings(params: Params) -> _search_StringsRequest:
    segment = require_str(params.get("segment"), field="segment selector")
    start = optional_str(params.get("start"))
    end = optional_str(params.get("end"))
    return _search_StringsRequest(
        matches=matcher_from_params(params),
        scan=bool(params.get("scan")),
        segment=segment,
        start=start,
        end=end,
    )


def _search_string_text(runtime: IdaRuntime, ea: int, length: int, strtype: int) -> str:
    value = runtime.ida_bytes.get_strlit_contents(ea, length, strtype)
    if value is None:
        return ""
    return value.decode("UTF-8", "replace")


def _search_defined_string_rows(
    runtime: IdaRuntime, *, ranges: tuple[SegmentRange, ...], matches: TextMatcher
) -> tuple[_search_StringRow, ...]:
    ida_strlist = runtime.ida_strlist
    string_types = list(
        dict.fromkeys(
            (
                runtime.ida_nalt.STRTYPE_TERMCHR,
                runtime.ida_nalt.STRTYPE_C,
                runtime.ida_nalt.STRTYPE_C_16,
                runtime.ida_nalt.STRTYPE_C_32,
                runtime.ida_nalt.STRTYPE_PASCAL,
                runtime.ida_nalt.STRTYPE_PASCAL_16,
                runtime.ida_nalt.STRTYPE_PASCAL_32,
                runtime.ida_nalt.STRTYPE_LEN2,
                runtime.ida_nalt.STRTYPE_LEN2_16,
                runtime.ida_nalt.STRTYPE_LEN2_32,
                runtime.ida_nalt.STRTYPE_LEN4,
                runtime.ida_nalt.STRTYPE_LEN4_16,
                runtime.ida_nalt.STRTYPE_LEN4_32,
            )
        )
    )
    options = ida_strlist.get_strlist_options()
    saved_strtypes = list(options.strtypes)
    saved_minlen = int(options.minlen)
    saved_display_only_existing_strings = bool(options.display_only_existing_strings)
    saved_only_7bit = bool(options.only_7bit)
    saved_ignore_heads = bool(options.ignore_heads)
    rows: list[_search_StringRow] = []
    try:
        options.strtypes = string_types
        options.minlen = 1
        options.display_only_existing_strings = True
        options.only_7bit = False
        options.ignore_heads = False
        ida_strlist.build_strlist()
        item = ida_strlist.string_info_t()
        for index in range(int(ida_strlist.get_strlist_qty())):
            if not ida_strlist.get_strlist_item(item, index):
                continue
            ea = int(item.ea)
            if not runtime.ea_in_ranges(ea, ranges):
                continue
            text = _search_string_text(runtime, ea, int(item.length), int(item.type))
            if matches(text):
                rows.append(_search_StringRow(address=hex(ea), text=text))
    finally:
        options.strtypes = saved_strtypes
        options.minlen = saved_minlen
        options.display_only_existing_strings = saved_display_only_existing_strings
        options.only_7bit = saved_only_7bit
        options.ignore_heads = saved_ignore_heads
        ida_strlist.build_strlist()
    return tuple(rows)


def _search_scan_string_rows(
    runtime: IdaRuntime, *, ranges: tuple[SegmentRange, ...], matches: TextMatcher
) -> tuple[_search_StringRow, ...]:
    rows: list[_search_StringRow] = []
    for scope in ranges:
        cursor = scope.start_ea
        while cursor < scope.end_ea:
            length = runtime.ida_bytes.get_max_strlit_length(
                cursor, runtime.ida_nalt.STRTYPE_C, runtime.ida_bytes.ALOPT_IGNHEADS
            )
            if length < 5 or cursor + length > scope.end_ea:
                cursor += 1
                continue
            text = _search_string_text(runtime, cursor, length, runtime.ida_nalt.STRTYPE_C)
            if not text:
                cursor += 1
                continue
            if matches(text):
                rows.append(_search_StringRow(address=hex(cursor), text=text))
            cursor += length
    return tuple(rows)


def _search_validate_dsc_string_scan_ranges(ranges: tuple[SegmentRange, ...]) -> None:
    requested = sum(max(0, item.end_ea - item.start_ea) for item in ranges)
    if requested <= _search_MAX_DSC_STRING_SCAN_BYTES:
        return
    raise IdaOperationError(
        "dyld shared cache string scans are limited to "
        f"{_search_MAX_DSC_STRING_SCAN_BYTES // _search_MEBIBYTE} MiB; "
        f"requested {requested // _search_MEBIBYTE} MiB"
    )


def _search_strings(context: OperationContext, request: _search_StringsRequest) -> tuple[_search_StringRow, ...]:
    runtime = context.runtime
    input_basename = os.path.basename(str(runtime.ida_nalt.get_input_file_path() or "").strip()).lower()
    is_dsc = input_basename == "dyld_shared_cache" or input_basename.startswith("dyld_shared_cache_")
    ranges = runtime.resolve_segment_ranges(
        request.segment,
        start=request.start,
        end=request.end,
        require_bounds=is_dsc and request.scan,
        missing_message="dyld shared cache string scan requires both start and end addresses",
    )
    if is_dsc:
        if not request.scan:
            raise IdaOperationError(
                "defined string listing is disabled for dyld shared caches; use "
                "`search strings --scan --segment ... --start ... --end ...` with a range of at most "
                f"{_search_MAX_DSC_STRING_SCAN_BYTES // _search_MEBIBYTE} MiB"
            )
        _search_validate_dsc_string_scan_ranges(ranges)
    read_strings = _search_scan_string_rows if request.scan else _search_defined_string_rows
    return read_strings(runtime, ranges=ranges, matches=request.matches)


def _search_string_list(context: OperationContext, segment: str | None) -> tuple[_search_StringListRow, ...]:
    runtime = context.runtime
    ranges = () if segment is None else runtime.resolve_segment_ranges(segment)
    rows: list[_search_StringListRow] = []
    for item in runtime.idautils.Strings():
        if item is None or (ranges and not runtime.ea_in_ranges(item.ea, ranges)):
            continue
        type_info = runtime.ida_bytes.print_strlit_type(item.strtype, runtime.ida_bytes.PSTF_TBRIEF)
        type_name = type_info[0] if type_info is not None else "unknown"
        rows.append(_search_StringListRow(address=hex(item.ea), length=item.length, type=type_name, text=str(item)))
    return tuple(rows)


def _search_imports(context: OperationContext, demangle: bool) -> tuple[_search_ImportModule, ...]:
    runtime = context.runtime
    modules: list[_search_ImportModule] = []
    for index in range(runtime.ida_nalt.get_import_module_qty()):
        module_name = runtime.ida_nalt.get_import_module_name(index) or "<unnamed>"
        entries: list[_search_ImportEntry] = []

        def imp_cb(ea: int, name: str | None, ordinal: int, entries: list[_search_ImportEntry] = entries) -> bool:
            entry: _search_ImportEntry = {"address": hex(ea), "name": name or f"ordinal_{ordinal}", "ordinal": ordinal}
            if demangle:
                entry["display_name"] = (runtime.demangle_name(name) if name else None) or entry["name"]
            entries.append(entry)
            return True

        runtime.ida_nalt.enum_import_names(index, imp_cb)
        modules.append(_search_ImportModule(module=module_name, entries=tuple(entries)))
    return tuple(modules)


# ---- Bookmark operations ----


class _bookmarks_EmptySlot(TypedDict):
    slot: int
    present: Literal[False]
    address: None
    comment: None


class _bookmarks_Bookmark(TypedDict):
    slot: int
    present: Literal[True]
    address: str
    comment: str


_bookmarks_BookmarkState = _bookmarks_Bookmark | _bookmarks_EmptySlot


@dataclass(frozen=True)
class _bookmarks_BookmarkChange:
    before: _bookmarks_BookmarkState
    desired: _bookmarks_BookmarkState


class _bookmarks_BookmarkList(TypedDict):
    bookmarks: list[_bookmarks_Bookmark]
    count: int


class _bookmarks_WriteResult(_bookmarks_Bookmark):
    changed: bool


class _bookmarks_DeleteResult(_bookmarks_EmptySlot):
    changed: bool


def _bookmarks_required_slot(params: Params) -> int:
    slot = optional_param_int(params, "slot", label="bookmark slot", minimum=0)
    if slot is None:
        raise IdaOperationError("bookmark slot is required")
    return slot


def _bookmarks_validate_slot(runtime: IdaRuntime, slot: int) -> int:
    ida_moves = runtime.ida_moves
    if slot > ida_moves.MAX_MARK_SLOT:
        raise IdaOperationError(f"bookmark slot must be less than or equal to {ida_moves.MAX_MARK_SLOT}")
    return slot


def _bookmarks_bookmark_template(runtime: IdaRuntime):
    ida_kernwin = runtime.ida_kernwin
    ida_moves = runtime.ida_moves
    place_id = ida_kernwin.get_place_class_id("idaplace_t")
    if place_id < 0:
        raise IdaOperationError("failed to resolve IDA bookmark place class")
    place = ida_kernwin.get_place_class_template(place_id)
    if place is None:
        raise IdaOperationError("failed to build an idaplace_t template for bookmarks")
    loc = ida_moves.lochist_entry_t()
    loc.set_place(place)
    return loc


def _bookmarks_bookmark_state(runtime: IdaRuntime, slot: int) -> _bookmarks_BookmarkState:
    ida_kernwin = runtime.ida_kernwin
    ida_moves = runtime.ida_moves
    loc = _bookmarks_bookmark_template(runtime)
    desc, found_slot = ida_moves.bookmarks_t.get(loc, slot, None)
    if desc is None or found_slot is None:
        return {"slot": slot, "present": False, "address": None, "comment": None}
    place = loc.place()
    idaplace = ida_kernwin.place_t.as_idaplace_t(place)
    if idaplace is None:
        raise IdaOperationError(f"failed to decode bookmark slot {slot}")
    address = hex(idaplace.ea)
    return {"slot": slot, "present": True, "address": address, "comment": desc}


def _bookmarks_bookmark_list(runtime: IdaRuntime) -> list[_bookmarks_Bookmark]:
    marks = runtime.ida_moves.bookmarks_t
    bookmarks: list[_bookmarks_Bookmark] = []
    for slot in range(marks.size(_bookmarks_bookmark_template(runtime), None)):
        state = _bookmarks_bookmark_state(runtime, slot)
        if state["present"]:
            bookmarks.append(state)
    return bookmarks


def _bookmarks_first_free_slot(runtime: IdaRuntime) -> int:
    ida_moves = runtime.ida_moves
    for slot in range(ida_moves.MAX_MARK_SLOT + 1):
        if not _bookmarks_bookmark_state(runtime, slot)["present"]:
            return slot
    raise IdaOperationError(f"no free bookmark slots remain (0..{ida_moves.MAX_MARK_SLOT})")


def _bookmarks_resolve_write(runtime: IdaRuntime, params: Params, *, add: bool = False) -> _bookmarks_BookmarkChange:
    slot = None if add else _bookmarks_required_slot(params)
    identifier = require_str(params.get("address"), field="address")
    slot = _bookmarks_first_free_slot(runtime) if slot is None else _bookmarks_validate_slot(runtime, slot)
    before = _bookmarks_bookmark_state(runtime, slot)
    address = hex(runtime.resolve_address(identifier))
    # IDA interprets an empty description as an erase.
    comment = str(params.get("comment") or address)
    return _bookmarks_BookmarkChange(before, {"slot": slot, "present": True, "address": address, "comment": comment})


def _bookmarks_resolve_delete(runtime: IdaRuntime, params: Params) -> _bookmarks_BookmarkChange:
    slot = _bookmarks_validate_slot(runtime, _bookmarks_required_slot(params))
    return _bookmarks_BookmarkChange(
        _bookmarks_bookmark_state(runtime, slot), {"slot": slot, "present": False, "address": None, "comment": None}
    )


def _bookmarks_get_bookmark(
    context: OperationContext, slot: int | None
) -> _bookmarks_BookmarkState | _bookmarks_BookmarkList:
    runtime = context.runtime
    if slot is None:
        bookmarks = _bookmarks_bookmark_list(runtime)
        return {"bookmarks": bookmarks, "count": len(bookmarks)}
    return _bookmarks_bookmark_state(runtime, _bookmarks_validate_slot(runtime, slot))


def _bookmarks_read_slot(context: OperationContext, request: _bookmarks_BookmarkChange) -> _bookmarks_BookmarkState:
    return _bookmarks_bookmark_state(context.runtime, request.before["slot"])


def _bookmarks_unchanged(request: _bookmarks_BookmarkChange) -> PreviewOutcome | None:
    if request.before == request.desired:
        return PreviewOutcome(
            result={**request.before, "changed": False},
            before=request.before,
            after=request.before,
            preview_mode="undo",
        )
    return None


def _bookmarks_apply_change(
    context: OperationContext, request: _bookmarks_BookmarkChange
) -> _bookmarks_WriteResult | _bookmarks_DeleteResult:
    runtime = context.runtime
    before, desired = request.before, request.desired
    if desired["present"]:
        slot = desired["slot"]
        ea = int(desired["address"], 16)
        with _bookmarks_edit_folders(runtime, before["address"], ea):
            runtime.ida_idc.mark_position(ea, 0, 0, 0, slot, desired["comment"])
            if _bookmarks_bookmark_state(runtime, slot) != desired:
                raise IdaOperationError(f"failed to set bookmark slot {slot}")
        return {**desired, "changed": True}
    _bookmarks_delete_bookmark(runtime, before)
    return {**desired, "changed": True}


class _bookmarks_FolderEntry(NamedTuple):
    path: str
    inode: int
    is_dir: bool


def _bookmarks_folder_order(tree, ida_dirtree) -> list[_bookmarks_FolderEntry]:
    entries = []

    class Visitor(ida_dirtree.dirtree_visitor_t):
        def visit(self, cursor, entry):
            path = tree.get_abspath(cursor)
            if path != "/":
                entries.append(_bookmarks_FolderEntry(path, entry.idx, entry.isdir))
            return 0

    tree.traverse(Visitor())
    return entries


def _bookmarks_restore_folders(
    tree, ida_dirtree, entries: list[_bookmarks_FolderEntry], current: list[_bookmarks_FolderEntry]
) -> None:
    # IDA may relink a surviving address at the root, including one already in a user folder.
    if current == entries:
        return
    expected = set(entries)
    actual = set(current)
    for path, _, is_dir in expected - actual:
        if is_dir or tree.link(path) != ida_dirtree.DTE_OK:
            raise IdaOperationError("failed to restore a bookmark folder entry")
    for path, _, is_dir in actual - expected:
        if is_dir or tree.unlink(path) != ida_dirtree.DTE_OK:
            raise IdaOperationError("failed to remove a redundant bookmark folder entry")
    # Compare traversal order within each folder, including user-ordered folders.
    ranks: dict[int, int] = {}
    for path, _, _ in entries:
        cursor = tree.make_cursor(path)
        rank = ranks.get(cursor.parent, 0)
        ranks[cursor.parent] = rank + 1
        if cursor.rank == rank or tree.is_dir_ordered(cursor.parent):
            continue
        if tree.change_rank(path, rank - cursor.rank) != ida_dirtree.DTE_OK:
            raise IdaOperationError("failed to preserve bookmark folder order")
    if _bookmarks_folder_order(tree, ida_dirtree) != entries:
        raise IdaOperationError("failed to preserve bookmark folders")


@contextlib.contextmanager
def _bookmarks_edit_folders(
    runtime: IdaRuntime, old_address: str | None, new_address: int | None
) -> Generator[None, None, None]:
    ida_dirtree = runtime.ida_dirtree
    tree = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_IDAPLACE_BOOKMARKS)
    expected = _bookmarks_folder_order(tree, ida_dirtree)
    yield
    current = _bookmarks_folder_order(tree, ida_dirtree)
    if old_address is not None and (old := int(old_address, 16)) != new_address:
        marks = runtime.ida_moves.bookmarks_t
        idc = runtime.ida_idc
        # Directory entries identify addresses shared by any number of slots.
        if not any(
            idc.get_marked_pos(i) == old for i in range(marks.size(_bookmarks_bookmark_template(runtime), None))
        ):
            expected = [entry for entry in expected if entry.is_dir or entry.inode != old]
    if new_address is not None and not any(entry.inode == new_address and not entry.is_dir for entry in expected):
        # Keep IDA's placement of a new address among the surviving entries.
        surviving = set(expected)
        with_new = [
            entry for entry in current if entry in surviving or (not entry.is_dir and entry.inode == new_address)
        ]
        if [entry for entry in with_new if entry in surviving] != expected:
            raise IdaOperationError("writing the bookmark changed unrelated folder entries")
        expected = with_new
    _bookmarks_restore_folders(tree, ida_dirtree, expected, current)


def _bookmarks_delete_bookmark(runtime: IdaRuntime, before: _bookmarks_BookmarkState) -> None:
    slot = before["slot"]
    marks = runtime.ida_moves.bookmarks_t
    loc = _bookmarks_bookmark_template(runtime)
    # Erasing a non-final index can truncate a different slot in IDA. Trim
    # from the end and replay the surviving native locations at their indices.
    remaining = [item for item in _bookmarks_bookmark_list(runtime) if item["slot"] != slot]
    higher = []
    last = marks.size(loc, None) - 1
    for index in range(slot + 1, last + 1):
        entry = _bookmarks_bookmark_template(runtime)
        desc, found = marks.get(entry, index, None)
        if found is not None:
            higher.append((index, entry, desc))
    with _bookmarks_edit_folders(runtime, before["address"], None):
        for index in range(last, slot - 1, -1):
            if not marks.erase(loc, index, None):
                raise IdaOperationError(f"failed to delete bookmark slot {slot}")
        for index, entry, desc in higher:
            if marks.mark(entry, index, None, desc, None) != index:
                raise IdaOperationError(f"failed to preserve bookmark slot {index}")
    if _bookmarks_bookmark_list(runtime) != remaining:
        raise IdaOperationError(f"failed to delete bookmark slot {slot} and preserve the remaining bookmarks")


# ---- Comment operations ----


_comments_ExtraScope = Literal["anterior", "posterior"]
_comments_CommentScope = Literal["line", "function"] | _comments_ExtraScope


@dataclass(frozen=True)
class _comments_CommentLookup:
    identifier: str
    scope: _comments_CommentScope
    repeatable: bool


@dataclass(frozen=True)
class _comments_CommentChange(_comments_CommentLookup):
    text: str


@dataclass(frozen=True)
class _comments_CommentView:
    address: str
    scope: _comments_CommentScope
    repeatable: bool
    comment: str | None


@dataclass(frozen=True)
class _comments_CommentMutationResult(_comments_CommentView):
    changed: bool


def _comments_normalize_comment_text(text: str | None) -> str | None:
    return None if text in (None, "") else str(text)


def _comments_function_for_comment(runtime: IdaRuntime, ea: int):
    func = runtime.ida_funcs.get_func(ea)
    if func is None:
        raise IdaOperationError(f"no function contains address {hex(ea)}")
    return func


def _comments_extra_anchor(runtime: IdaRuntime, scope: _comments_ExtraScope) -> int:
    ida_lines = runtime.ida_lines
    return ida_lines.E_PREV if scope == "anterior" else ida_lines.E_NEXT


def _comments_read_extra_comment(runtime: IdaRuntime, ea: int, *, scope: _comments_ExtraScope) -> str | None:
    ida_lines = runtime.ida_lines
    index = _comments_extra_anchor(runtime, scope)
    lines: list[str] = []
    while True:
        line = ida_lines.get_extra_cmt(ea, index)
        if line is None:
            break
        lines.append(str(line))
        index += 1
    return "\n".join(lines) or None


def _comments_extra_comment_lines(text: str | None) -> list[str]:
    return text.split("\n") if text else []


def _comments_set_extra_comment_lines(
    runtime: IdaRuntime, ea: int, *, scope: _comments_ExtraScope, lines: list[str]
) -> None:
    ida_lines = runtime.ida_lines
    anchor = _comments_extra_anchor(runtime, scope)
    ida_lines.delete_extra_cmts(ea, anchor)
    for index, line in enumerate(lines):
        if not ida_lines.update_extra_cmt(ea, anchor + index, line):
            raise IdaOperationError(f"failed to set {scope} comment at {hex(ea)}")


def _comments_write_extra_comment(
    runtime: IdaRuntime, ea: int, *, scope: _comments_ExtraScope, text: str | None
) -> None:
    before = _comments_read_extra_comment(runtime, ea, scope=scope)
    before_lines = _comments_extra_comment_lines(before)
    new_lines = _comments_extra_comment_lines(text)
    try:
        _comments_set_extra_comment_lines(runtime, ea, scope=scope, lines=new_lines)
    except Exception as exc:
        try:
            _comments_set_extra_comment_lines(runtime, ea, scope=scope, lines=before_lines)
        except Exception as restore_exc:
            raise IdaOperationError(
                f"failed to restore {scope} comment at {hex(ea)} after update failure"
            ) from restore_exc
        raise IdaOperationError(f"failed to set {scope} comment at {hex(ea)}") from exc


def _comments_comment_view(context: OperationContext, request: _comments_CommentLookup) -> _comments_CommentView:
    runtime = context.runtime
    ida_bytes = runtime.ida_bytes
    ea = runtime.resolve_address(request.identifier)
    if request.scope == "line":
        comment = _comments_normalize_comment_text(ida_bytes.get_cmt(ea, request.repeatable))
    elif request.scope == "function":
        func = _comments_function_for_comment(runtime, ea)
        comment = _comments_normalize_comment_text(runtime.ida_funcs.get_func_cmt(func, request.repeatable))
        ea = func.start_ea
    else:
        comment = _comments_read_extra_comment(runtime, ea, scope=request.scope)
    return _comments_CommentView(address=hex(ea), scope=request.scope, repeatable=request.repeatable, comment=comment)


def _comments_write_comment(runtime: IdaRuntime, request: _comments_CommentChange) -> _comments_CommentMutationResult:
    ida_bytes = runtime.ida_bytes
    ea = runtime.resolve_address(request.identifier)
    if request.scope == "line":
        if not ida_bytes.set_cmt(ea, request.text, request.repeatable):
            raise IdaOperationError(f"failed to set comment at {hex(ea)}")
        comment = _comments_normalize_comment_text(ida_bytes.get_cmt(ea, request.repeatable))
    elif request.scope == "function":
        func = _comments_function_for_comment(runtime, ea)
        if not runtime.ida_funcs.set_func_cmt(func, request.text, request.repeatable):
            raise IdaOperationError(f"failed to set function comment at {hex(func.start_ea)}")
        ea = func.start_ea
        comment = _comments_normalize_comment_text(runtime.ida_funcs.get_func_cmt(func, request.repeatable))
    else:
        _comments_write_extra_comment(runtime, ea, scope=request.scope, text=request.text)
        comment = _comments_read_extra_comment(runtime, ea, scope=request.scope)
    return _comments_CommentMutationResult(
        address=hex(ea), scope=request.scope, repeatable=request.repeatable, comment=comment, changed=True
    )


def _comments_parse_lookup(params: Params) -> _comments_CommentLookup:
    identifier = require_str(params.get("address"), field="address")
    scope = str(params.get("scope") or "line").strip().lower()
    if scope not in {"line", "function", "anterior", "posterior"}:
        raise IdaOperationError(f"unsupported comment scope: {scope}")
    repeatable = bool(params.get("repeatable"))
    if repeatable and scope in {"anterior", "posterior"}:
        raise IdaOperationError("repeatable comments are only supported for line or function scope")
    return _comments_CommentLookup(identifier=identifier, scope=scope, repeatable=repeatable)


def _comments_parse_change(params: Params, *, delete: bool = False) -> _comments_CommentChange:
    request = _comments_parse_lookup(params)
    return _comments_CommentChange(
        identifier=request.identifier,
        text="" if delete else str(params.get("text") or ""),
        scope=request.scope,
        repeatable=request.repeatable,
    )


def _comments_change_comment(
    context: OperationContext, change: _comments_CommentChange
) -> _comments_CommentMutationResult:
    before = _comments_comment_view(context, change)
    desired = _comments_normalize_comment_text(change.text)
    if before.comment == desired:
        return _comments_CommentMutationResult(
            address=before.address,
            scope=before.scope,
            repeatable=before.repeatable,
            comment=before.comment,
            changed=False,
        )

    def restore() -> None:
        try:
            _comments_restore_comment(context, change, before)
        except Exception as restore_exc:
            raise IdaOperationError(f"failed to restore {change.scope} comment after mutation failure") from restore_exc

    with _restore_on_error(restore):
        return _comments_write_comment(context.runtime, change)


def _comments_restore_comment(
    context: OperationContext,
    _request: _comments_CommentLookup,
    before: _comments_CommentView,
) -> None:
    runtime = context.runtime
    ea = runtime.resolve_address(before.address)
    text = "" if before.comment is None else before.comment
    if before.scope == "line":
        if not runtime.ida_bytes.set_cmt(ea, text, before.repeatable):
            raise IdaOperationError(f"failed to restore comment at {hex(ea)}")
        return
    if before.scope == "function":
        func = _comments_function_for_comment(runtime, ea)
        if not runtime.ida_funcs.set_func_cmt(func, text, before.repeatable):
            raise IdaOperationError(f"failed to restore function comment at {hex(func.start_ea)}")
        return
    _comments_set_extra_comment_lines(
        runtime,
        ea,
        scope=before.scope,
        lines=_comments_extra_comment_lines(before.comment),
    )


# ---- Name operations ----


@dataclass(frozen=True)
class _names_NameSetRequest:
    ea: int
    new_name: str
    restore_flags: int


@dataclass(frozen=True)
class _names_NameState:
    address: str
    name: str


@dataclass(frozen=True)
class _names_NameMutationResult:
    address: str
    name: str
    changed: bool


def _names_resolve_name_set(runtime: IdaRuntime, params: Params) -> _names_NameSetRequest:
    identifier = require_str(params.get("identifier"), field="address or identifier")
    new_name = require_str(params.get("new_name"), field="new name")
    ida_name = runtime.ida_name
    ida_bytes = runtime.ida_bytes
    ea = runtime.resolve_address(identifier)
    restore_flags = ida_name.SN_CHECK
    restore_flags |= ida_name.SN_AUTO if ida_bytes.has_auto_name(ida_bytes.get_flags(ea)) else ida_name.SN_NON_AUTO
    restore_flags |= ida_name.SN_PUBLIC if ida_name.is_public_name(ea) else ida_name.SN_NON_PUBLIC
    restore_flags |= ida_name.SN_WEAK if ida_name.is_weak_name(ea) else ida_name.SN_NON_WEAK
    if not ida_name.is_in_nlist(ea):
        restore_flags |= ida_name.SN_NOLIST
    return _names_NameSetRequest(ea=ea, new_name=new_name, restore_flags=restore_flags)


def _names_name_state(context: OperationContext, request: _names_NameSetRequest) -> _names_NameState:
    runtime = context.runtime
    ida_name = runtime.ida_name
    ea = request.ea
    return _names_NameState(address=hex(ea), name=ida_name.get_name(ea) or "")


def _names_set_name(context: OperationContext, request: _names_NameSetRequest) -> _names_NameMutationResult:
    runtime = context.runtime
    ida_name = runtime.ida_name
    ea = request.ea
    before = _names_name_state(context, request)
    if before.name == request.new_name:
        return _names_NameMutationResult(address=before.address, name=before.name, changed=False)
    with _restore_on_error(partial(_names_restore_name, context, request, before)):
        if not ida_name.set_name(ea, request.new_name, ida_name.SN_CHECK):
            raise IdaOperationError(f"failed to set name at {hex(ea)}")
        after = ida_name.get_name(ea) or ""
        if after != request.new_name:
            raise IdaOperationError(f"failed to read back name at {hex(ea)}")
    return _names_NameMutationResult(address=hex(ea), name=after, changed=True)


def _names_restore_name(
    context: OperationContext,
    request: _names_NameSetRequest,
    before: _names_NameState,
) -> None:
    runtime = context.runtime
    ida_name = runtime.ida_name
    ea = request.ea
    if not ida_name.set_name(ea, before.name, request.restore_flags):
        raise IdaOperationError(f"failed to restore name at {hex(ea)}")
    if request.restore_flags & ida_name.SN_NOLIST:
        ida_name.hide_name(ea)


# ---- Local-variable operations ----


@dataclass(frozen=True)
class _locals_LocalId:
    value: str


# A name, an index in the decompiled list, or a stable storage-location ID.
_locals_LocalSelector = str | int | _locals_LocalId


class _locals_BareType(NamedTuple):
    text: str


class _locals_Rename(NamedTuple):
    new_name: str


class _locals_Retype(NamedTuple):
    declaration: str | _locals_BareType
    new_name: str | None = None


_locals_Change = _locals_Rename | _locals_Retype
_locals_EditAction = Literal["rename", "retype", "update"]


@dataclass(frozen=True)
class _locals_LocalPlanItem:
    selector: _locals_LocalSelector
    change: _locals_Change


@dataclass(frozen=True)
class _locals_LocalEditRequest(_IdentifierRequest):
    item: _locals_LocalPlanItem
    action: _locals_EditAction


@dataclass(frozen=True)
class _locals_LocalApplyPlanRequest(_IdentifierRequest):
    items: tuple[_locals_LocalPlanItem, ...]


@dataclass(frozen=True)
class _locals_LocalRow:
    index: int
    local_id: str
    definition_address: str
    location: str
    name: str
    display_name: str
    type: str
    is_arg: bool
    is_stack: bool
    stack_offset: int | None
    size: int


@dataclass(frozen=True)
class _locals_LocalListResult:
    function: str
    address: str
    locals: tuple[_locals_LocalRow, ...]


@dataclass(frozen=True)
class _locals_LocalMutationResult(_locals_LocalListResult):
    changed: Literal[True]


@dataclass(frozen=True)
class _locals_AppliedLocalPlanItem:
    index: int
    local_id: str
    old_name: str
    new_name: str | None
    decl: str | None


@dataclass(frozen=True)
class _locals_LocalApplyPlanResult(_locals_LocalMutationResult):
    applied: tuple[_locals_AppliedLocalPlanItem, ...]


@dataclass(frozen=True)
class _locals_SelectedLocal:
    name: str
    locator: Any
    display_name: str


@dataclass(frozen=True)
class _locals_IndexedLocal(_locals_SelectedLocal):
    index: int
    local_id: str


_locals_LOCAL_ID_NEW_RE = re.compile(
    "^(?P<kind>stack|reg|regpair)\\((?P<body>[^)]*)\\)@(?P<defea>0x[0-9a-fA-F]+|\\d+)$", re.IGNORECASE
)
_locals_LOCAL_SELECTOR_GUIDANCE = (
    "list locals again to confirm current names and prefer a stable selector such as local_id or index"
)


def _locals_parse_local_selector(params: Params, *, name_key: str) -> _locals_LocalSelector:
    name = str(params.get(name_key) or "").strip() or None
    local_id = str(params.get("local_id") or "").strip() or None
    index = optional_param_int(params, "index", label="local index", minimum=0)
    if local_id is not None:
        if index is not None:
            raise IdaOperationError("--local-id and --index are mutually exclusive; got: local_id, index")
        return _locals_LocalId(local_id)
    if index is not None:
        return index
    if name is None:
        raise IdaOperationError(f"local selector is required via {name_key}, local_id, or index")
    return name


def _locals_change(
    new_name: str | None,
    declaration: str | _locals_BareType | None,
    *,
    missing: str,
) -> _locals_Change:
    if declaration is not None:
        return _locals_Retype(declaration, new_name)
    if new_name is not None:
        return _locals_Rename(new_name)
    raise IdaOperationError(missing)


def _locals_parse_edit(params: Params, *, action: _locals_EditAction) -> _locals_LocalEditRequest:
    if action == "rename":
        new_name = str(params.get("new_name") or "")
        if not new_name:
            raise IdaOperationError("new local variable name is required")
        change = _locals_Rename(new_name)
    elif action == "retype":
        decl = str(params.get("decl") or "")
        if not decl:
            raise IdaOperationError("local variable declaration is required")
        change = _locals_Retype(decl)
    else:
        change = _locals_change(
            optional_str(params.get("new_name")),
            optional_str(params.get("decl")),
            missing="at least one of new_name or decl is required",
        )
    return _locals_LocalEditRequest(
        identifier=require_str(params.get("identifier"), field="address or identifier"),
        item=_locals_LocalPlanItem(
            _locals_parse_local_selector(params, name_key="old_name" if action == "rename" else "local_name"),
            change,
        ),
        action=action,
    )


def _locals_local_plan_selector(raw: Mapping[Any, object], *, index: int) -> _locals_LocalSelector:
    name = str(raw.get("name") or "").strip() or None
    local_id = str(raw.get("local_id") or "").strip() or None
    raw_index = raw.get("index")
    try:
        local_index = None if raw_index in (None, "") else parse_int_text(raw_index, label="local index", minimum=0)
    except ValueError as exc:
        raise IdaOperationError(f"local apply item {index}: {exc}") from exc
    if local_id is not None and local_index is not None:
        raise IdaOperationError(f"local apply item {index}: local_id and index are mutually exclusive")
    if name is not None:
        if local_id is not None or local_index is not None:
            raise IdaOperationError(f"local apply item {index}: do not combine name with local_id or index")
        return name
    if local_id is not None:
        return _locals_LocalId(local_id)
    if local_index is not None:
        return local_index
    raise IdaOperationError(f"local apply item {index}: selector is required via local_id, index, or name")


def _locals_parse_local_apply_plan(params: Params) -> _locals_LocalApplyPlanRequest:
    raw_items = params.get("items")
    if not isinstance(raw_items, list):
        raise IdaOperationError("local apply requires a JSON list of item objects")
    if not raw_items:
        raise IdaOperationError("local apply requires at least one item")
    items: list[_locals_LocalPlanItem] = []
    for item_index, raw in enumerate(raw_items, start=1):
        if not isinstance(raw, dict):
            raise IdaOperationError(f"local apply item {item_index}: expected object")
        unsupported_fields = set(raw) - {"name", "local_id", "index", "rename", "decl", "type"}
        if unsupported_fields:
            fields_text = ", ".join(sorted(str(field) for field in unsupported_fields))
            raise IdaOperationError(f"local apply item {item_index}: unsupported field(s): {fields_text}")
        decl = optional_str(raw.get("decl"))
        type_text = optional_str(raw.get("type"))
        if decl is not None and type_text is not None:
            raise IdaOperationError(f"local apply item {item_index}: use either decl or type, not both")
        change = _locals_change(
            optional_str(raw.get("rename")),
            _locals_BareType(type_text) if type_text is not None else decl,
            missing=f"local apply item {item_index}: at least one of rename, decl, or type is required",
        )
        items.append(_locals_LocalPlanItem(_locals_local_plan_selector(raw, index=item_index), change))
    return _locals_LocalApplyPlanRequest(
        identifier=require_str(params.get("identifier"), field="address or identifier"),
        items=tuple(items),
    )


def _locals_vdloc_text(location) -> str:
    if location.is_stkoff():
        return f"stack({location.stkoff()})"
    if location.is_reg1():
        return f"reg({location.reg1()})"
    if location.is_reg2():
        return f"regpair({location.reg1()},{location.reg2()})"
    return "unknown"


def _locals_local_identity(lvar) -> tuple[str, str, str]:
    definition_address = hex(lvar.defea)
    location = _locals_vdloc_text(lvar.location)
    return (definition_address, location, f"{location}@{definition_address}")


def _locals_safe_local_id(lvar) -> str:
    with suppress_recoverable_ida_errors():
        return _locals_local_identity(lvar)[2]
    return ""


def _locals_normalize_local_location_text(text: str) -> str:
    value = str(text).strip()
    match = re.fullmatch("(?P<kind>stack|reg|regpair)\\((?P<body>[^)]*)\\)", value, re.IGNORECASE)
    if match:
        kind = match.group("kind").lower()
        body = match.group("body").strip()
        if kind in {"stack", "reg"} and body:
            with contextlib.suppress(ValueError):
                body = str(int(body, 0))
        elif kind == "regpair" and body:
            left, sep, right = body.partition(",")
            if sep:
                with contextlib.suppress(ValueError):
                    left = str(int(left.strip(), 0))
                with contextlib.suppress(ValueError):
                    right = str(int(right.strip(), 0))
                body = f"{left},{right}"
        return f"{kind}({body})"
    return value


def _locals_normalize_local_id_text(local_id: str) -> str:
    text = str(local_id).strip()
    match = _locals_LOCAL_ID_NEW_RE.match(text)
    if match:
        defea_text = match.group("defea")
        with contextlib.suppress(ValueError):
            defea_text = hex(int(defea_text, 0))
        location_text = _locals_normalize_local_location_text(f"{match.group('kind')}({match.group('body')})")
        return f"{location_text}@{defea_text}"
    return text


def _locals_parse_var_decl(runtime: IdaRuntime, decl: str, *, error_message: str):
    tif = runtime.ida_typeinf.tinfo_t()
    parse_text = decl.strip()
    if not parse_text.endswith(";"):
        parse_text += ";"
    parse_flags = runtime.ida_typeinf.PT_VAR | runtime.ida_typeinf.PT_SIL | runtime.ida_typeinf.PT_SEMICOLON
    if not runtime.ida_typeinf.parse_decl(tif, None, parse_text, parse_flags):
        raise IdaOperationError(error_message)
    return tif


def _locals_decompile_locals(runtime: IdaRuntime, func_ea: int, *, action: str):
    cfunc = runtime.require_hexrays().decompile(func_ea)
    if cfunc is None:
        raise IdaOperationError(f"failed to {action} for {hex(func_ea)}")
    return cfunc


def _locals_lvar_locator(runtime: IdaRuntime, lvar):
    locator = runtime.require_hexrays().lvar_locator_t()
    locator.defea = lvar.defea
    locator.location = lvar.location
    return locator


def _locals_local_row(runtime: IdaRuntime, index: int, lvar, saved) -> _locals_LocalRow:
    stack_offset = None
    if lvar.is_stk_var():
        with suppress_recoverable_ida_errors():
            stack_offset = lvar.get_stkoff()
    definition_address, location, local_id = _locals_local_identity(lvar)
    name = lvar.name or ""
    if saved is not None and saved.name:
        name = str(saved.name)
    type_text = runtime.tinfo_decl(lvar.tif, multi=False)
    if saved is not None:
        saved_type = ""
        with suppress_recoverable_ida_errors():
            saved_type = saved.type._print() if saved.type else ""
        if saved_type:
            type_text = saved_type
    return _locals_LocalRow(
        index=index,
        local_id=local_id,
        definition_address=definition_address,
        location=location,
        name=name,
        display_name=name or f"<unnamed_{index}>",
        type=type_text,
        is_arg=lvar.is_arg_var,
        is_stack=lvar.is_stk_var(),
        stack_offset=stack_offset,
        size=lvar.width,
    )


def _locals_local_rows(runtime: IdaRuntime, func_ea: int) -> tuple[_locals_LocalRow, ...]:
    ida_hexrays = runtime.require_hexrays()
    cfunc = _locals_decompile_locals(runtime, func_ea, action="inspect locals")
    user_rows: dict[tuple[int, str], Any] = {}
    user_info = ida_hexrays.lvar_uservec_t()
    if ida_hexrays.restore_user_lvar_settings(user_info, func_ea):
        for saved in user_info.lvvec:
            user_rows[saved.ll.defea, _locals_vdloc_text(saved.ll.location)] = saved
    rows: list[_locals_LocalRow] = []
    for index, lvar in enumerate(cfunc.get_lvars()):
        saved = user_rows.get((lvar.defea, _locals_vdloc_text(lvar.location)))
        rows.append(_locals_local_row(runtime, index, lvar, saved))
    return tuple(rows)


def _locals_local_list_result(runtime: IdaRuntime, func_ea: int) -> _locals_LocalListResult:
    return _locals_LocalListResult(
        function=runtime.function_name(func_ea), address=hex(func_ea), locals=_locals_local_rows(runtime, func_ea)
    )


def _locals_select_local(runtime: IdaRuntime, func_ea: int, selector: _locals_LocalSelector) -> _locals_SelectedLocal:
    if isinstance(selector, str):
        ida_hexrays = runtime.require_hexrays()
        locator = ida_hexrays.lvar_locator_t()
        if not ida_hexrays.locate_lvar(locator, func_ea, selector):
            raise IdaOperationError(
                f"local variable not found: {selector}; {_locals_LOCAL_SELECTOR_GUIDANCE}"
                f"{_locals_available_locals_suffix(runtime, func_ea)}"
            )
        return _locals_SelectedLocal(name=selector, locator=locator, display_name=selector)
    cfunc = _locals_decompile_locals(runtime, func_ea, action="inspect locals")
    return _locals_select_local_from_lvars(runtime, func_ea, list(cfunc.get_lvars()), selector)


def _locals_select_local_from_lvars(
    runtime: IdaRuntime, func_ea: int, lvars: list[Any], selector: _locals_LocalSelector
) -> _locals_IndexedLocal:
    if isinstance(selector, _locals_LocalId):
        normalized = _locals_normalize_local_id_text(selector.value)
        matches = [
            (index, lvar)
            for index, lvar in enumerate(lvars)
            if _locals_normalize_local_id_text(_locals_local_identity(lvar)[2]) == normalized
        ]
        label = f"local id `{selector.value}`"
    elif isinstance(selector, int):
        matches = [(selector, lvars[selector])] if 0 <= selector < len(lvars) else []
        label = f"local index {selector}"
    else:
        matches = [(index, lvar) for index, lvar in enumerate(lvars) if str(lvar.name or "") == selector]
        label = f"local name `{selector}`"
    if not matches:
        raise IdaOperationError(
            f"local variable not found for {label}; {_locals_LOCAL_SELECTOR_GUIDANCE}"
            f"{_locals_available_locals_suffix(runtime, func_ea)}"
        )
    if len(matches) > 1:
        raise IdaOperationError(f"multiple locals matched {label}; use local_id or index instead")
    index, lvar = matches[0]
    name = str(lvar.name or "")
    return _locals_IndexedLocal(
        name=name,
        locator=_locals_lvar_locator(runtime, lvar),
        display_name=name or f"<unnamed_{index}>",
        index=index,
        local_id=_locals_safe_local_id(lvar),
    )


def _locals_available_locals_suffix(runtime: IdaRuntime, func_ea: int) -> str:
    rows: tuple[_locals_LocalRow, ...] = ()
    with suppress_recoverable_ida_errors():
        rows = _locals_local_rows(runtime, func_ea)
    if not rows:
        return ""
    rendered: list[str] = []
    for row in rows[:12]:
        name = row.display_name or row.name or f"<unnamed_{row.index}>"
        rendered.append(f"#{row.index} {name} ({row.local_id})")
    suffix = "; available locals: " + ", ".join(rendered)
    if len(rows) > 12:
        suffix += f", ... {len(rows) - 12} more"
    return suffix


def _locals_dirty_local_cfunc(runtime: IdaRuntime, func_ea: int) -> None:
    ida_hexrays = runtime.require_hexrays()
    with suppress_recoverable_ida_errors():
        ida_hexrays.mark_cfunc_dirty(func_ea, False)
        ida_hexrays.clear_cached_cfuncs()


def _locals_cleanup_local_preview(
    context: OperationContext,
    request: _IdentifierRequest,
) -> None:
    runtime = context.runtime
    with suppress_recoverable_ida_errors():
        func_ea = runtime.function_ea(request.identifier)
        _locals_dirty_local_cfunc(runtime, func_ea)


def _locals_local_list(
    context: OperationContext,
    request: _IdentifierRequest,
) -> _locals_LocalListResult:
    runtime = context.runtime
    func_ea = runtime.function_ea(request.identifier)
    return _locals_local_list_result(runtime, func_ea)


def _locals_prepare_change(
    runtime: IdaRuntime,
    selected: _locals_SelectedLocal,
    change: _locals_Change,
) -> tuple[Any, int, str | None]:
    ida_hexrays = runtime.require_hexrays()
    info = ida_hexrays.lvar_saved_info_t()
    info.ll = selected.locator
    name = change.new_name or selected.name
    info.name = name
    flags = ida_hexrays.MLI_NAME if change.new_name is not None else 0
    if isinstance(change, _locals_Rename):
        return info, flags, None
    decl = change.declaration
    if isinstance(decl, _locals_BareType):
        if not name:
            raise IdaOperationError("local apply type entries for unnamed locals require a rename or full decl")
        decl = f"{decl.text.rstrip(';')} {name};"
    info.type = _locals_parse_var_decl(
        runtime, decl, error_message=f"failed to parse local variable declaration: {decl}"
    )
    return info, flags | ida_hexrays.MLI_TYPE, decl


def _locals_local_edit(context: OperationContext, request: _locals_LocalEditRequest) -> _locals_LocalMutationResult:
    runtime = context.runtime
    func_ea = runtime.function_ea(request.identifier)
    selected = _locals_select_local(runtime, func_ea, request.item.selector)
    change = request.item.change
    info, flags, decl = _locals_prepare_change(runtime, selected, change)
    if not runtime.require_hexrays().modify_user_lvar_info(func_ea, flags, info):
        action = {
            "rename": "rename local variable",
            "retype": "update local variable type",
            "update": "update local variable",
        }
        raise IdaOperationError(f"failed to {action[request.action]}: {selected.display_name}")
    _locals_dirty_local_cfunc(runtime, func_ea)
    try:
        refreshed = _locals_local_list_result(runtime, func_ea)
    except Exception as exc:
        parts = []
        if change.new_name is not None:
            parts.append(f"renamed local variable `{selected.display_name}` to `{change.new_name}`")
        if decl is not None:
            parts.append(f"updated local variable type for `{change.new_name or selected.display_name}`")
        detail = str(exc) or type(exc).__name__
        raise IdaOperationError(f"{' and '.join(parts)} but failed to read back locals: {detail}") from exc
    return _locals_LocalMutationResult(
        function=refreshed.function,
        address=refreshed.address,
        locals=refreshed.locals,
        changed=True,
    )


def _locals_local_apply_plan(
    context: OperationContext, request: _locals_LocalApplyPlanRequest
) -> _locals_LocalApplyPlanResult:
    runtime = context.runtime
    ida_hexrays = runtime.require_hexrays()
    func_ea = runtime.function_ea(request.identifier)
    cfunc = _locals_decompile_locals(runtime, func_ea, action="inspect locals")
    lvars = list(cfunc.get_lvars())
    prepared: list[tuple[_locals_IndexedLocal, Any, int, _locals_LocalPlanItem, str | None]] = []
    for item in request.items:
        selected = _locals_select_local_from_lvars(runtime, func_ea, lvars, item.selector)
        info, modify_flag, decl = _locals_prepare_change(runtime, selected, item.change)
        prepared.append((selected, info, modify_flag, item, decl))
    applied: list[_locals_AppliedLocalPlanItem] = []
    for selected, info, modify_flag, item, decl in prepared:
        if not ida_hexrays.modify_user_lvar_info(func_ea, modify_flag, info):
            raise IdaOperationError(f"failed to apply local plan item for `{selected.display_name}`")
        applied.append(
            _locals_AppliedLocalPlanItem(
                index=selected.index,
                local_id=selected.local_id,
                old_name=selected.name,
                new_name=item.change.new_name,
                decl=decl,
            )
        )
    _locals_dirty_local_cfunc(runtime, func_ea)
    try:
        refreshed = _locals_local_list_result(runtime, func_ea)
    except Exception as exc:
        detail = str(exc) or exc.__class__.__name__
        raise IdaOperationError(f"applied local plan but failed to read back locals: {detail}") from exc
    return _locals_LocalApplyPlanResult(
        function=refreshed.function,
        address=refreshed.address,
        locals=refreshed.locals,
        changed=True,
        applied=tuple(applied),
    )


# ---- Prototype operations ----


_prototypes_PROTO_BUILTIN_TOKENS = frozenset(
    {
        "__cdecl",
        "__fastcall",
        "__hidden",
        "__int128",
        "__int16",
        "__int32",
        "__int64",
        "__int8",
        "__noreturn",
        "__pascal",
        "__ptr32",
        "__ptr64",
        "__stdcall",
        "__thiscall",
        "__usercall",
        "__userpurge",
        "__return_ptr",
        "bool",
        "char",
        "class",
        "const",
        "double",
        "enum",
        "float",
        "int",
        "long",
        "short",
        "signed",
        "size_t",
        "struct",
        "u16",
        "u32",
        "u64",
        "u8",
        "uint16_t",
        "uint32_t",
        "uint64_t",
        "uint8_t",
        "uintptr_t",
        "union",
        "unsigned",
        "void",
        "volatile",
        "wchar_t",
        "s8",
        "s16",
        "s32",
        "s64",
        "int8_t",
        "int16_t",
        "int32_t",
        "int64_t",
    }
)


@dataclass(frozen=True)
class _prototypes_PrototypeCheckRequest(_IdentifierRequest):
    decl: str


@dataclass(frozen=True)
class _prototypes_PrototypeSetRequest(_prototypes_PrototypeCheckRequest):
    preview_decompile: bool = False
    propagate_callers: bool = False
    preserve_cc: bool = False


@dataclass(frozen=True)
class _prototypes_PrototypeView:
    address: str
    prototype: str


@dataclass(frozen=True)
class _prototypes_PrototypePreviewView(_prototypes_PrototypeView):
    decompile: str


@dataclass(frozen=True)
class _prototypes_PrototypePreviewErrorView(_prototypes_PrototypeView):
    decompile: None
    decompile_error: str


@dataclass(frozen=True)
class _prototypes_PrototypeMutationResult(_prototypes_PrototypeView):
    changed: bool
    callers_considered: int = 0
    callers_updated: int = 0
    callers_failed: int = 0


@dataclass(frozen=True)
class _prototypes_PrototypeCheckResult:
    address: str
    success: bool
    parsed: bool
    is_function: bool
    arglocs_calculated: bool | None
    unknown_types: tuple[str, ...]
    diagnostics: tuple[str, ...]


def _prototypes_parse_proto_set(params: Params) -> _prototypes_PrototypeSetRequest:
    declaration = _prototypes_parse_proto_check(params)
    return _prototypes_PrototypeSetRequest(
        identifier=declaration.identifier,
        decl=declaration.decl,
        preview_decompile=bool(params.get("preview_decompile")),
        propagate_callers=bool(params.get("propagate_callers")),
        preserve_cc=bool(params.get("preserve_cc")),
    )


def _prototypes_parse_proto_check(params: Params) -> _prototypes_PrototypeCheckRequest:
    decl = str(params.get("decl") or "")
    if not decl:
        raise IdaOperationError("prototype declaration is required")
    return _prototypes_PrototypeCheckRequest(
        identifier=require_str(params.get("identifier"), field="address or identifier"),
        decl=decl,
    )


def _prototypes_prototype_view(
    context: OperationContext, request: _IdentifierRequest
) -> _prototypes_PrototypeView | _prototypes_PrototypePreviewView | _prototypes_PrototypePreviewErrorView:
    runtime = context.runtime
    ea = runtime.function_ea(request.identifier)
    prototype = runtime.ida_typeinf.print_type(ea, runtime.ida_typeinf.PRTYPE_1LINE) or ""
    if not isinstance(request, _prototypes_PrototypeSetRequest) or not request.preview_decompile:
        return _prototypes_PrototypeView(address=hex(ea), prototype=prototype)
    try:
        cfunc = runtime.require_hexrays().decompile(ea)
        if cfunc is None:
            raise IdaOperationError(f"failed to decompile function at {hex(ea)}")
    except Exception as exc:
        detail = str(exc) or exc.__class__.__name__
        return _prototypes_PrototypePreviewErrorView(
            address=hex(ea), prototype=prototype, decompile=None, decompile_error=detail
        )
    return _prototypes_PrototypePreviewView(
        address=hex(ea), prototype=prototype, decompile=runtime.pseudocode_text(cfunc)
    )


def _prototypes_propagate_callee_tinfo(runtime: IdaRuntime, callee_ea: int, tif) -> tuple[int, int, int]:
    callers_considered = 0
    callers_updated = 0
    callers_failed = 0
    seen: set[int] = set()
    for ref in runtime.idautils.CodeRefsTo(callee_ea, 0):
        if ref in seen:
            continue
        seen.add(ref)
        insn = runtime.ida_ua.insn_t()
        if not runtime.ida_ua.decode_insn(insn, ref):
            continue
        if not runtime.ida_idp.is_call_insn(insn):
            continue
        callers_considered += 1
        if runtime.ida_typeinf.apply_callee_tinfo(ref, tif):
            callers_updated += 1
        else:
            callers_failed += 1
    return (callers_considered, callers_updated, callers_failed)


def _prototypes_unknown_proto_types(runtime: IdaRuntime, decl: str) -> list[str]:
    working = decl.strip().rstrip(";")
    working = re.sub("@<[^>]+>", "", working)
    header, _, params_text = working.partition("(")
    param_chunks = [" ".join(header.split()[:-1])]
    if params_text:
        params_body = params_text.rsplit(")", 1)[0]
        for raw_param in params_body.split(","):
            segment = raw_param.strip()
            if not segment or segment == "void":
                continue
            param_name = re.search("([A-Za-z_][A-Za-z0-9_]*)\\s*$", segment)
            if param_name:
                segment = segment[: param_name.start()].strip()
            param_chunks.append(segment)
    unknown: list[str] = []
    seen: set[str] = set()
    for chunk in param_chunks:
        for token in re.findall("[A-Za-z_][A-Za-z0-9_]*", chunk):
            if token in _prototypes_PROTO_BUILTIN_TOKENS or token in seen or runtime.find_named_type(token) is not None:
                continue
            seen.add(token)
            unknown.append(token)
    return unknown


def _prototypes_parse_prototype_decl(runtime: IdaRuntime, decl: str):
    ida_typeinf = runtime.ida_typeinf
    parse_text = decl.strip()
    if not parse_text.endswith(";"):
        parse_text += ";"
    parse_flags = ida_typeinf.PT_VAR | ida_typeinf.PT_SIL | ida_typeinf.PT_SEMICOLON
    if "::" in parse_text:
        parse_flags |= ida_typeinf.PT_RELAXED
    tif = ida_typeinf.tinfo_t()
    return tif if ida_typeinf.parse_decl(tif, None, parse_text, parse_flags) else None


def _prototypes_prototype_arglocs_ok(runtime: IdaRuntime, tif) -> bool:
    if not tif.is_func():
        return False
    ida_typeinf = runtime.ida_typeinf
    details = ida_typeinf.func_type_data_t()
    return bool(tif.get_func_details(details, ida_typeinf.GTD_CALC_ARGLOCS))


def _prototypes_mark_prototype_dirty(runtime: IdaRuntime, ea: int, *, include_callers: bool) -> None:
    try:
        ida_hexrays = runtime.require_hexrays()
    except Exception:
        return
    with suppress_recoverable_ida_errors():
        ida_hexrays.mark_cfunc_dirty(ea, False)
        if include_callers:
            for ref in runtime.idautils.CodeRefsTo(ea, 0):
                caller = runtime.ida_funcs.get_func(ref)
                if caller is not None:
                    ida_hexrays.mark_cfunc_dirty(caller.start_ea, False)
        ida_hexrays.clear_cached_cfuncs()


def _prototypes_proto_check(
    context: OperationContext, request: _prototypes_PrototypeCheckRequest
) -> _prototypes_PrototypeCheckResult:
    runtime = context.runtime
    ea = runtime.function_ea(request.identifier)
    unknown_types = tuple(_prototypes_unknown_proto_types(runtime, request.decl))
    diagnostics: list[str] = []
    tif = _prototypes_parse_prototype_decl(runtime, request.decl)
    parsed = tif is not None
    is_function = False
    arglocs_calculated: bool | None = None
    if tif is None:
        if unknown_types:
            diagnostics.append("unknown type(s): " + ", ".join(unknown_types))
        else:
            diagnostics.append("IDA failed to parse the prototype declaration")
    else:
        is_function = bool(tif.is_func())
        if not is_function:
            diagnostics.append("declaration parsed but did not produce a function type")
        arglocs_calculated = _prototypes_prototype_arglocs_ok(runtime, tif)
        if arglocs_calculated is False:
            diagnostics.append("IDA could not calculate function argument locations")
    return _prototypes_PrototypeCheckResult(
        address=hex(ea),
        success=parsed and is_function and (arglocs_calculated is not False),
        parsed=parsed,
        is_function=is_function,
        arglocs_calculated=arglocs_calculated,
        unknown_types=unknown_types,
        diagnostics=tuple(diagnostics),
    )


def _prototypes_proto_set(
    context: OperationContext, request: _prototypes_PrototypeSetRequest
) -> _prototypes_PrototypeMutationResult:
    runtime = context.runtime
    ea = runtime.function_ea(request.identifier)
    decl = request.decl
    original_name = runtime.ida_name.get_name(ea) or ""
    unknown_types = _prototypes_unknown_proto_types(runtime, decl)
    tif = _prototypes_parse_prototype_decl(runtime, decl)
    if tif is None:
        if unknown_types:
            rendered = ", ".join(unknown_types)
            raise IdaOperationError(f"failed to apply prototype at {hex(ea)}; unknown type(s): {rendered}")
        current_prototype = runtime.ida_typeinf.print_type(ea, runtime.ida_typeinf.PRTYPE_1LINE) or ""
        raise IdaOperationError(
            f"failed to apply prototype at {hex(ea)}; current prototype: {current_prototype or '<unknown>'}; "
            "check declaration syntax, parser limitations, missing support types, and retry after "
            "`function prototype show`"
        )
    if request.preserve_cc:
        original = runtime.ida_typeinf.tinfo_t()
        original_details = runtime.ida_typeinf.func_type_data_t()
        updated_details = runtime.ida_typeinf.func_type_data_t()
        if not runtime.ida_nalt.get_tinfo(original, ea) or not original.get_func_details(original_details):
            raise IdaOperationError(f"cannot preserve calling convention at {hex(ea)}: no existing function type")
        if not tif.get_func_details(updated_details):
            raise IdaOperationError(f"cannot preserve calling convention at {hex(ea)}: declaration is not a function")
        original_cc = original_details.get_cc()
        if runtime.ida_typeinf.is_user_cc(original_cc):
            if len(updated_details) != len(original_details):
                raise IdaOperationError(
                    f"cannot preserve calling convention at {hex(ea)}: explicit argument locations "
                    "require the same parameter count; supply explicit locations without --preserve-cc"
                )
            original_return_size = original_details.rettype.get_size()
            if original_details.rettype.is_void():
                return_location_compatible = updated_details.rettype.is_void()
            else:
                return_location_compatible = (
                    not updated_details.rettype.is_void()
                    and original_return_size != runtime.ida_typeinf.BADSIZE
                    and updated_details.rettype.get_size() == original_return_size
                )
            if not return_location_compatible:
                raise IdaOperationError(
                    f"cannot preserve calling convention at {hex(ea)}: explicit return location "
                    "requires the same return type size; supply explicit locations without --preserve-cc"
                )
            for index, argument in enumerate(updated_details):
                original_argument = original_details[index]
                original_size = original_argument.type.get_size()
                if original_size == runtime.ida_typeinf.BADSIZE or argument.type.get_size() != original_size:
                    raise IdaOperationError(
                        f"cannot preserve calling convention at {hex(ea)}: explicit location for parameter "
                        f"{index + 1} requires the same type size; supply explicit locations without --preserve-cc"
                    )
                argument.argloc = original_argument.argloc
            updated_details.retloc = original_details.retloc
        updated_details.set_cc(original_cc)
        if not tif.create_func(updated_details):
            raise IdaOperationError(f"failed to preserve calling convention at {hex(ea)}")
    if not runtime.ida_typeinf.apply_tinfo(ea, tif, runtime.ida_typeinf.TINFO_DEFINITE):
        current_prototype = runtime.ida_typeinf.print_type(ea, runtime.ida_typeinf.PRTYPE_1LINE) or ""
        raise IdaOperationError(
            f"failed to apply prototype at {hex(ea)}; current prototype: {current_prototype or '<unknown>'}; "
            "parsed declaration successfully but apply_tinfo failed"
        )
    callers_considered = 0
    callers_updated = 0
    callers_failed = 0
    if request.propagate_callers:
        callers_considered, callers_updated, callers_failed = _prototypes_propagate_callee_tinfo(runtime, ea, tif)
    _prototypes_mark_prototype_dirty(runtime, ea, include_callers=request.propagate_callers)
    normalized_decl = decl if decl.endswith(";") else f"{decl};"
    if original_name and re.search("~[A-Za-z_][A-Za-z0-9_]*\\s*\\(", normalized_decl):
        current_name = runtime.ida_name.get_name(ea) or ""
        if current_name and current_name != original_name:
            with suppress_recoverable_ida_errors():
                runtime.ida_name.set_name(ea, original_name, runtime.ida_name.SN_CHECK)
    return _prototypes_PrototypeMutationResult(
        address=hex(ea),
        prototype=runtime.ida_typeinf.print_type(ea, runtime.ida_typeinf.PRTYPE_1LINE) or "",
        changed=True,
        callers_considered=callers_considered,
        callers_updated=callers_updated,
        callers_failed=callers_failed,
    )


# ---- Named-type operations ----


@dataclass(frozen=True)
class _NamedTypeRequest:
    name: str


class _named_types_NamedTypeDepsResult(NamedTypeRow):
    dependencies_included: Literal[True]


@dataclass(frozen=True)
class _named_types_StructFieldSetRequest(_NamedTypeRequest):
    field_name: str
    decl: str
    offset: int

    def apply(self, runtime: IdaRuntime, tif) -> None:
        offset_bits = self.offset * 8
        member_tif = _named_types_parse_member_type(runtime, self.decl, self.field_name)
        if tif.is_union():
            idx, udm = tif.get_udm(self.field_name)
        else:
            idx, udm = tif.get_udm_by_offset(offset_bits)
        if idx >= 0 and udm is not None and (udm.offset == offset_bits):
            _named_types_ensure_terr_ok(runtime, tif.set_udm_type(idx, member_tif), "failed to set field type")
            if udm.name != self.field_name:
                _named_types_ensure_terr_ok(runtime, tif.rename_udm(idx, self.field_name), "failed to rename field")
        else:
            _named_types_ensure_terr_ok(
                runtime, tif.add_udm(self.field_name, member_tif, offset_bits), "failed to add field"
            )


@dataclass(frozen=True)
class _named_types_StructFieldRenameRequest(_NamedTypeRequest):
    field_name: str
    new_name: str

    def apply(self, runtime: IdaRuntime, tif) -> None:
        idx = _named_types_struct_member_index(tif, self.name, self.field_name)
        _named_types_ensure_terr_ok(runtime, tif.rename_udm(idx, self.new_name), "failed to rename field")


@dataclass(frozen=True)
class _named_types_StructFieldDeleteRequest(_NamedTypeRequest):
    field_name: str

    def apply(self, runtime: IdaRuntime, tif) -> None:
        idx = _named_types_struct_member_index(tif, self.name, self.field_name)
        _named_types_ensure_terr_ok(runtime, tif.del_udm(idx), "failed to delete field")


@dataclass(frozen=True)
class _named_types_EnumMemberSetRequest(_NamedTypeRequest):
    member_name: str
    value: int
    mask: int | None

    def apply(self, runtime: IdaRuntime, tif) -> None:
        ida_typeinf = runtime.ida_typeinf
        mask = ida_typeinf.DEFMASK64 if self.mask is None else self.mask
        idx, _edm = tif.get_edm(self.member_name)
        if idx >= 0:
            _named_types_ensure_terr_ok(runtime, tif.edit_edm(idx, self.value, mask), "failed to edit enum member")
        else:
            _named_types_ensure_terr_ok(
                runtime, tif.add_edm(self.member_name, self.value, mask), "failed to add enum member"
            )


@dataclass(frozen=True)
class _named_types_EnumMemberRenameRequest(_NamedTypeRequest):
    member_name: str
    new_name: str

    def apply(self, runtime: IdaRuntime, tif) -> None:
        idx, _edm = tif.get_edm(self.member_name)
        if idx < 0:
            raise IdaOperationError(f"enum member not found: {self.name}.{self.member_name}")
        _named_types_ensure_terr_ok(runtime, tif.rename_edm(idx, self.new_name), "failed to rename enum member")


@dataclass(frozen=True)
class _named_types_EnumMemberDeleteRequest(_NamedTypeRequest):
    member_name: str

    def apply(self, runtime: IdaRuntime, tif) -> None:
        _named_types_ensure_terr_ok(runtime, tif.del_edm(self.member_name), "failed to delete enum member")


class _named_types_NamedTypeView(NamedTypeRow):
    size: int | None
    size_known: bool


class _named_types_StructuredTypeView(_named_types_NamedTypeView):
    layout: str
    members: list[StructMemberRow]


class _named_types_EnumTypeView(_named_types_NamedTypeView):
    members: list[EnumMemberRow]


class _named_types_StructView(TypedDict):
    name: str
    kind: NamedTypeKind
    layout: str
    members: list[StructMemberRow]


class _named_types_StructMutationResult(_named_types_StructView):
    changed: bool


class _named_types_EnumView(NamedTypeRow):
    members: list[EnumMemberRow]


class _named_types_EnumMutationResult(_named_types_EnumView):
    changed: bool


_named_types_UNKNOWN_TINFO_SIZE_THRESHOLD = 1 << 63


def _named_types_parse_show(params: Params, *, field: str = "type name") -> _NamedTypeRequest:
    return _NamedTypeRequest(name=require_str(params.get("name"), field=field))


def _named_types_parse_struct_field_set(params: Params) -> _named_types_StructFieldSetRequest:
    struct_name = require_str(params.get("struct_name"), field="struct name")
    field_name = require_str(params.get("field_name"), field="field name")
    decl = str(params.get("decl") or "")
    if not decl:
        raise IdaOperationError("struct field declaration is required")
    offset = param_int(params, "offset", label="struct field offset", minimum=0)
    return _named_types_StructFieldSetRequest(name=struct_name, field_name=field_name, decl=decl, offset=offset)


def _named_types_parse_struct_field_rename(params: Params) -> _named_types_StructFieldRenameRequest:
    return _named_types_StructFieldRenameRequest(
        name=require_str(params.get("struct_name"), field="struct name"),
        field_name=require_str(params.get("field_name"), field="field name"),
        new_name=require_str(params.get("new_name"), field="new field name"),
    )


def _named_types_parse_struct_field_delete(params: Params) -> _named_types_StructFieldDeleteRequest:
    return _named_types_StructFieldDeleteRequest(
        name=require_str(params.get("struct_name"), field="struct name"),
        field_name=require_str(params.get("field_name"), field="field name"),
    )


def _named_types_parse_enum_member_set(params: Params) -> _named_types_EnumMemberSetRequest:
    return _named_types_EnumMemberSetRequest(
        name=require_str(params.get("enum_name"), field="enum name"),
        member_name=require_str(params.get("member_name"), field="enum member name"),
        value=param_int(params, "value", label="enum member value"),
        mask=optional_param_int(params, "mask", label="enum member mask"),
    )


def _named_types_parse_enum_member_rename(params: Params) -> _named_types_EnumMemberRenameRequest:
    return _named_types_EnumMemberRenameRequest(
        name=require_str(params.get("enum_name"), field="enum name"),
        member_name=require_str(params.get("member_name"), field="enum member name"),
        new_name=require_str(params.get("new_name"), field="new enum member name"),
    )


def _named_types_parse_enum_member_delete(params: Params) -> _named_types_EnumMemberDeleteRequest:
    return _named_types_EnumMemberDeleteRequest(
        name=require_str(params.get("enum_name"), field="enum name"),
        member_name=require_str(params.get("member_name"), field="enum member name"),
    )


def _named_types_normalize_tinfo_size(value: Any) -> int | None:
    try:
        size = int(value)
    except (TypeError, ValueError):
        return None
    if size < 0 or size >= _named_types_UNKNOWN_TINFO_SIZE_THRESHOLD:
        return None
    return size


def _named_types_ensure_terr_ok(runtime: IdaRuntime, code: int, action: str) -> None:
    ida_typeinf = runtime.ida_typeinf
    if code != ida_typeinf.TERR_OK:
        raise IdaOperationError(f"{action}: {ida_typeinf.tinfo_errstr(code)}")


def _named_types_persist_and_read(
    context: OperationContext,
    request: _NamedTypeRequest,
    tif,
    read: Callable[[OperationContext, _NamedTypeRequest], ResultT],
) -> ResultT:
    name = request.name
    ida_typeinf = context.runtime.ida_typeinf
    code = tif.set_named_type(None, name, ida_typeinf.NTF_REPLACE)
    if code != ida_typeinf.TERR_OK:
        raise IdaOperationError(f"failed to persist type `{name}`: {ida_typeinf.tinfo_errstr(code)}")
    try:
        return read(context, request)
    except Exception as exc:
        detail = str(exc) or type(exc).__name__
        raise IdaOperationError(f"persisted named type `{name}` but failed to read it back: {detail}") from exc


def _named_types_struct_member_index(tif, struct_name: str, field_name: str) -> int:
    idx, _udm = tif.get_udm(field_name)
    if idx < 0:
        raise IdaOperationError(f"struct field not found: {struct_name}.{field_name}")
    return idx


def _named_types_parse_member_type(runtime: IdaRuntime, decl: str, field_name: str):
    ida_typeinf = runtime.ida_typeinf
    tif = ida_typeinf.tinfo_t()
    parse_flags = ida_typeinf.PT_VAR | ida_typeinf.PT_SIL | ida_typeinf.PT_SEMICOLON
    raw_decl = decl.strip()
    normalized_decl = f"{raw_decl.rstrip(';')};"
    candidates: list[str] = []
    if re.search(f"(?<![A-Za-z0-9_]){re.escape(field_name)}(?![A-Za-z0-9_])", raw_decl):
        candidates.append(normalized_decl)
    candidates.append(f"{raw_decl.rstrip(';')} {field_name};")
    for parse_text in dict.fromkeys(candidates):
        if ida_typeinf.parse_decl(tif, None, parse_text, parse_flags):
            return tif
    raise IdaOperationError(f"failed to parse member type: {decl}")


def _named_types_type_list(
    context: OperationContext, matches: TextMatcher, *, kinds: tuple[NamedTypeKind, ...] | None = None
) -> list[NamedTypeRow]:
    return context.runtime.list_named_types(matches=matches, kinds=kinds)


def _named_types_type_show(
    context: OperationContext, request: _NamedTypeRequest
) -> _named_types_NamedTypeView | _named_types_StructuredTypeView | _named_types_EnumTypeView:
    runtime = context.runtime
    tif = runtime.get_named_type(request.name)
    kind = runtime.classify_tinfo(tif)
    size = _named_types_normalize_tinfo_size(tif.get_size())
    decl = runtime.tinfo_decl(tif, name=request.name, multi=True)
    view = _named_types_NamedTypeView(name=request.name, kind=kind, size=size, size_known=size is not None, decl=decl)
    if kind in {"struct", "union"}:
        return _named_types_StructuredTypeView(**view, layout=decl, members=runtime.tinfo_members(tif))
    if kind == "enum":
        return _named_types_EnumTypeView(**view, members=runtime.enum_members(tif))
    return view


def _named_types_type_deps(context: OperationContext, request: _NamedTypeRequest) -> _named_types_NamedTypeDepsResult:
    runtime = context.runtime
    tif = runtime.get_named_type(request.name)
    kind = runtime.classify_tinfo(tif)
    decl = _named_types_print_type_deps(runtime, {request.name: tif})
    return _named_types_NamedTypeDepsResult(
        name=request.name,
        kind=kind,
        decl=decl,
        dependencies_included=True,
    )


def _named_types_print_type_deps(runtime: IdaRuntime, named_types: Mapping[str, Any]) -> str:
    ida_typeinf = runtime.ida_typeinf
    ordinals: set[int] = set()
    for name, tif in named_types.items():
        ordinal = int(tif.get_ordinal())
        if ordinal <= 0:
            raise IdaOperationError(f"named type has no local ordinal: {name}")
        ordinals.add(ordinal)

    class Sink(ida_typeinf.text_sink_t):
        def __init__(self) -> None:
            super().__init__()
            self.text = ""

        def _print(self, text):
            self.text += str(text)
            return 0

    sink = Sink()
    flags = ida_typeinf.PDF_INCL_DEPS | ida_typeinf.PDF_DEF_FWD
    til = next(iter(named_types.values())).get_til()
    exported = int(ida_typeinf.print_decls(sink, til, sorted(ordinals), flags))
    decl = sink.text.strip()
    if exported == 0 or not decl:
        raise IdaOperationError(f"failed to export dependencies for named types: {', '.join(named_types)}")
    return decl


def _named_types_struct_view(
    context: OperationContext,
    request: _NamedTypeRequest,
) -> _named_types_StructView:
    runtime = context.runtime
    name = request.name
    tif = runtime.get_struct_or_union(name)
    return _named_types_StructView(
        name=name,
        kind=runtime.classify_tinfo(tif),
        layout=runtime.tinfo_decl(tif, name=name, multi=True),
        members=runtime.tinfo_members(tif),
    )


def _named_types_edit_struct(
    context: OperationContext,
    request: _named_types_StructFieldSetRequest
    | _named_types_StructFieldRenameRequest
    | _named_types_StructFieldDeleteRequest,
) -> _named_types_StructMutationResult:
    runtime = context.runtime
    tif = runtime.get_struct_or_union(request.name)
    request.apply(runtime, tif)
    shown = _named_types_persist_and_read(context, request, tif, _named_types_struct_view)
    return {**shown, "changed": True}


def _named_types_enum_view(
    context: OperationContext,
    request: _NamedTypeRequest,
) -> _named_types_EnumView:
    runtime = context.runtime
    name = request.name
    tif = runtime.get_named_type(name, kind="enum")
    return _named_types_EnumView(
        name=name,
        kind="enum",
        decl=runtime.tinfo_decl(tif, name=name, multi=True),
        members=runtime.enum_members(tif),
    )


def _named_types_edit_enum(
    context: OperationContext,
    request: _named_types_EnumMemberSetRequest
    | _named_types_EnumMemberRenameRequest
    | _named_types_EnumMemberDeleteRequest,
) -> _named_types_EnumMutationResult:
    runtime = context.runtime
    tif = runtime.get_named_type(request.name, kind="enum")
    request.apply(runtime, tif)
    shown = _named_types_persist_and_read(context, request, tif, _named_types_enum_view)
    return {**shown, "changed": True}


# ---- Type declaration ----


_type_declare_FORWARD_DECL_RE = re.compile(
    "^\\s*(?:typedef\\s+)?(?:struct|class|union)\\s+(?P<tag>[A-Za-z_][A-Za-z0-9_:]*)(?:\\s+(?P<alias>[A-Za-z_][A-Za-z0-9_:]*))?\\s*;\\s*$",
    re.DOTALL,
)
_type_declare_CONCRETE_TYPE_RE = re.compile(
    r"""
    \b(?:struct|class|union|enum(?:\s+(?:class|struct))?)\s+
    (?:(?:__cppobj|__packed|__unaligned)\s+)*
    (?P<name>[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)
    (?:\s+final)?\s*
    (?::(?!:)[^;{}]+)?\s*\{
    """,
    re.DOTALL | re.VERBOSE,
)
_type_declare_TYPEDEF_ALIAS_RE = re.compile(
    "^\\s*typedef\\s+(?:struct|class|union|enum)\\s+(?:(?P<tag>[A-Za-z_][A-Za-z0-9_:]*)\\s*)?\\{.*\\}\\s*(?P<alias>[A-Za-z_][A-Za-z0-9_:]*)\\s*;\\s*$",
    re.DOTALL,
)
_type_declare_TYPEDEF_FUNC_ALIAS_RE = re.compile(
    "^\\s*typedef\\b.*\\(\\s*\\*\\s*(?P<alias>[A-Za-z_][A-Za-z0-9_:]*)\\s*\\)\\s*\\([^;]*\\)\\s*;\\s*$", re.DOTALL
)
_type_declare_TYPEDEF_SIMPLE_ALIAS_RE = re.compile(
    "^\\s*typedef\\b.*?\\b(?P<alias>[A-Za-z_][A-Za-z0-9_:]*)\\s*;\\s*$", re.DOTALL
)
_type_declare_BY_VALUE_MEMBER_RE = re.compile(
    "^(?:typedef\\s+)?(?:(?:const|volatile|mutable|signed|unsigned|short|long)\\s+)*(?:(?:struct|class|union)\\s+)?(?P<type>[A-Za-z_][A-Za-z0-9_:]*)(?:\\s+(?:const|volatile))*\\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\\s*(?:\\[[^\\]]+\\])?\\s*$",
    re.DOTALL,
)
_type_declare_BUILTIN_MEMBER_TYPES = frozenset(
    {
        "bool",
        "char",
        "double",
        "float",
        "int",
        "long",
        "short",
        "signed",
        "size_t",
        "ssize_t",
        "unsigned",
        "void",
        "wchar_t",
        "__int8",
        "__int16",
        "__int32",
        "__int64",
        "__int128",
    }
)
_type_declare_AppliedAlias = TypedDict("_type_declare_AppliedAlias", {"from": str, "to": str, "count": int})


class _type_declare_BlockingMember(TypedDict):
    type_name: str
    member_name: str


class _type_declare_BisectTrial(TypedDict):
    prefix_count: int
    errors: int
    success: bool


_type_declare_DiagnosticKind = Literal[
    "cppobj_hint",
    "forward_declaration_hint",
    "class_keyword_hint",
    "namespace_hint",
    "unterminated_declaration",
    "unbalanced_braces",
    "parser_error",
    "bisect_unavailable",
    "bisect_culprit",
    "bisect_context_hint",
    "opaque_by_value_member_hint",
]


class _type_declare_TypeDiagnostic(TypedDict, total=False):
    kind: Required[_type_declare_DiagnosticKind]
    message: Required[str]
    line: int
    end_line: int
    snippet: str
    construct: str
    balance: int


class _type_declare_SourceLocation(TypedDict):
    line: int
    end_line: int
    snippet: str


class _type_declare_FailingDeclaration(_type_declare_SourceLocation):
    index: int
    standalone_errors: int
    standalone_success: bool


class _type_declare_BisectReport(TypedDict):
    requested: Literal[True]
    mode: Literal["ordered_prefix"]
    declaration_count: int
    message: str


class _type_declare_BisectUnavailable(_type_declare_BisectReport):
    supported: Literal[False]
    trials: NotRequired[list[_type_declare_BisectTrial]]
    diagnostics: NotRequired[list[_type_declare_TypeDiagnostic]]


class _type_declare_BisectCulprit(_type_declare_BisectReport):
    supported: Literal[True]
    trials: list[_type_declare_BisectTrial]
    diagnostics: list[_type_declare_TypeDiagnostic]
    failing_declaration: _type_declare_FailingDeclaration
    blocking_members: NotRequired[list[_type_declare_BlockingMember]]


_type_declare_TypeDeclareBisectResult = _type_declare_BisectUnavailable | _type_declare_BisectCulprit


class _type_declare_TypeDeclareResult(TypedDict):
    errors: int
    replace: bool
    check: NotRequired[Literal[True]]
    aliases_applied: list[_type_declare_AppliedAlias]
    diagnostics: list[_type_declare_TypeDiagnostic]
    imported_types: list[str]
    replaced_types: list[str]
    declaration_count: int
    success: bool
    bisect: _type_declare_TypeDeclareBisectResult | None


_type_declare_NamedTypeSnapshot = dict[str, str]


class _type_declare_TypeCollisionError(IdaOperationError):
    """A parser changed an existing local definition without replacement permission."""


@dataclass(frozen=True)
class _type_declare_DeclarationChunk:
    text: str
    start_line: int
    end_line: int
    terminated: bool
    directives: str = ""

    def source_location(self) -> _type_declare_SourceLocation:
        return {"line": self.start_line, "end_line": self.end_line, "snippet": self.text[:240]}


@dataclass(frozen=True)
class _type_declare_TypeDeclareRequest:
    decl: str
    aliases_applied: list[_type_declare_AppliedAlias]
    chunks: Sequence[_type_declare_DeclarationChunk]
    brace_balance: int
    replace: bool
    bisect: bool
    clang: bool


@dataclass(frozen=True)
class _type_declare_TypeDeclarePreviewSnapshot:
    type_count: int
    class_count: int
    declarations: dict[str, str | None]


def _type_declare_named_type_map(rows: list[NamedTypeRow]) -> _type_declare_NamedTypeSnapshot:
    return {item["name"]: item["decl"] for item in rows}


def _type_declare_named_types_snapshot(runtime: IdaRuntime) -> _type_declare_NamedTypeSnapshot:
    return _type_declare_named_type_map(runtime.list_named_types())


# Quoted text and escape sequences are disjoint. Consume them without building
# a backtracking stack proportional to the length of a string literal.
_type_declare_LITERALS_AND_COMMENTS = r"""
    "(?:[^"\\]++|\\.)*+(?:"|\\?\Z)
  | '(?:[^'\\]++|\\.)*+(?:'|\\?\Z)
  | (?P<comment>//[^\n]*|/\*.*?(?:\*/|\Z))
"""
_type_declare_NON_CODE = re.compile(_type_declare_LITERALS_AND_COMMENTS, re.VERBOSE | re.DOTALL)
_type_declare_CHUNK_TOKENS = re.compile(
    _type_declare_LITERALS_AND_COMMENTS
    # A directive and its backslash-continued lines are opaque to the declaration parser.
    + r"| ^[^\S\n]*(?P<directive>\#(?:[^\n]*\\[^\S\n]*\n)*[^\n]*(?:\n|\Z)) | [(){};]",
    re.VERBOSE | re.DOTALL | re.MULTILINE,
)
_type_declare_CHUNK_WHITESPACE = re.compile(r"[ \t\r\n]+")


def _type_declare_strip_comments_preserve_lines(text: str) -> str:
    def replace_comment(match: re.Match[str]) -> str:
        token = match[0]
        return " " + "\n" * token.count("\n") if match.lastgroup == "comment" else token

    return _type_declare_NON_CODE.sub(replace_comment, text)


def _type_declare_strip_preprocessor_lines(text: str, *, preserve_pragmas: bool = False) -> str:
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    in_directive_continuation = False
    retain_directive = False
    for line in lines:
        stripped = line.lstrip()
        is_directive = stripped.startswith("#") or in_directive_continuation
        if is_directive:
            if not in_directive_continuation:
                retain_directive = preserve_pragmas and bool(re.match(r"#\s*pragma\b", stripped))
            newline = "\n" if line.endswith("\n") else ""
            out.append(line if retain_directive else newline)
            in_directive_continuation = line.rstrip().endswith("\\")
            continue
        in_directive_continuation = False
        out.append(line)
    return "".join(out)


def _type_declare_parse_request(params: Params) -> _type_declare_TypeDeclareRequest:
    decl = _type_declare_strip_comments_preserve_lines(str(params.get("decl") or ""))
    decl = _type_declare_strip_preprocessor_lines(decl, preserve_pragmas=True)
    if not _type_declare_strip_preprocessor_lines(decl).strip():
        raise IdaOperationError("type declarations are required via --decl or --file")
    try:
        aliases = parse_aliases(_param_items(params, "aliases"))
    except ValueError as exc:
        raise IdaOperationError(str(exc)) from exc
    decl, applied = _type_declare_apply_type_aliases(decl, aliases)
    chunks, balance = _type_declare_parse_declaration_chunks(decl)
    return _type_declare_TypeDeclareRequest(
        decl=decl,
        aliases_applied=applied,
        chunks=chunks,
        brace_balance=balance,
        replace=bool(params.get("replace")),
        bisect=bool(params.get("bisect")),
        clang=bool(params.get("clang")),
    )


def _type_declare_parse_check_request(params: Params) -> _type_declare_TypeDeclareRequest:
    if {"replace", "bisect"} & params.keys():
        raise IdaOperationError("type check does not accept replace or bisect parameters")
    return _type_declare_parse_request(params)


def _type_declare_apply_type_aliases(
    decl: str, aliases: list[_type_declare_TypeAlias]
) -> tuple[str, list[_type_declare_AppliedAlias]]:
    updated = decl
    applied: list[_type_declare_AppliedAlias] = []
    for alias in aliases:
        src = alias["from"]
        dst = alias["to"]
        pattern = re.compile(
            f"(?:(?P<global_prefix>(?:^|(?<=[^A-Za-z0-9_:]))::)|(?<![A-Za-z0-9_:]))(?P<name>{re.escape(src)})(?![A-Za-z0-9_:])"
        )

        def replace(match: re.Match[str], *, replacement: str = dst) -> str:
            prefix = match.group("global_prefix") or ""
            return f"{prefix}{replacement}"

        updated, count = pattern.subn(replace, updated)
        if count:
            applied.append({"from": src, "to": dst, "count": count})
    return (updated, applied)


def _type_declare_parse_declaration_chunks(text: str) -> tuple[list[_type_declare_DeclarationChunk], int]:
    chunks: list[_type_declare_DeclarationChunk] = []
    directives = ""
    start = 0
    start_line = line = 1
    brace_depth = paren_depth = 0
    for token in _type_declare_CHUNK_TOKENS.finditer(text):
        if token.lastgroup == "directive":
            directives += token["directive"]
            continue
        match token[0]:
            case "{":
                brace_depth += 1
            case "}":
                brace_depth = max(0, brace_depth - 1)
            case "(":
                paren_depth += 1
            case ")":
                paren_depth = max(0, paren_depth - 1)
            case ";" if not brace_depth and not paren_depth:
                end = token.end()
                line += text.count("\n", start, end)
                chunks.append(
                    _type_declare_DeclarationChunk(text[start:end].strip(), start_line, line, True, directives)
                )
                start = end
                space = _type_declare_CHUNK_WHITESPACE.match(text, start)
                start_line = line + (space[0].count("\n") if space else 0)
                directives = ""
    tail = text[start:].strip()
    if _type_declare_strip_preprocessor_lines(tail).strip():
        chunks.append(
            _type_declare_DeclarationChunk(tail, start_line, line + text.count("\n", start), False, directives)
        )
    elif tail and chunks:
        previous = chunks[-1]
        chunks[-1] = replace(previous, text=previous.text + "\n" + tail, directives=previous.directives + directives)
    return chunks, brace_depth


def _type_declare_chunk_type_diagnostics(
    chunk: _type_declare_DeclarationChunk, *, aliases_applied: list[_type_declare_AppliedAlias]
) -> list[_type_declare_TypeDiagnostic]:
    text = _type_declare_strip_preprocessor_lines(chunk.text)
    diagnostics: list[_type_declare_TypeDiagnostic] = []

    def hint(kind: _type_declare_DiagnosticKind, message: str, construct: str) -> None:
        diagnostics.append(
            {
                "kind": kind,
                "message": message,
                "line": chunk.start_line,
                "end_line": chunk.end_line,
                "snippet": text[:240],
                "construct": construct,
            }
        )

    if "__cppobj" in text:
        hint(
            kind="cppobj_hint",
            message=(
                "IDA may reject `__cppobj` in local type imports; retry with plain `struct` declarations "
                "and concrete placeholder support types"
            ),
            construct="__cppobj",
        )
    if re.match("^\\s*(class|struct|union)\\s+[A-Za-z_][A-Za-z0-9_:]*\\s*;\\s*$", text):
        hint(
            kind="forward_declaration_hint",
            message=(
                "forward declarations are often insufficient here; import a concrete placeholder definition "
                "instead of only `type_name;`"
            ),
            construct="forward_declaration",
        )
    if "__cppobj" not in text and re.search("\\bclass\\s+[A-Za-z_][A-Za-z0-9_:]*\\b", text):
        hint(
            kind="class_keyword_hint",
            message=(
                "if this is a recovered object layout, retry with plain `struct` declarations instead of `class` syntax"
            ),
            construct="class",
        )
    if "::" in text and (not aliases_applied):
        hint(
            kind="namespace_hint",
            message="namespace-qualified identifiers may require --alias old=new before import",
            construct="::",
        )
    return diagnostics


def _type_declare_type_declare_diagnostics(
    request: _type_declare_TypeDeclareRequest, errors: int
) -> list[_type_declare_TypeDiagnostic]:
    diagnostics: dict[tuple[str, int | None, str | None], _type_declare_TypeDiagnostic] = {}

    def add_unique(item: _type_declare_TypeDiagnostic) -> None:
        key = (item["kind"], item.get("line"), item.get("construct"))
        diagnostics.setdefault(key, item)

    for chunk in request.chunks:
        if not chunk.terminated:
            add_unique(
                _type_declare_TypeDiagnostic(
                    kind="unterminated_declaration",
                    message="declaration does not end with a top-level semicolon",
                    **chunk.source_location(),
                )
            )
    if request.brace_balance > 0:
        add_unique(
            _type_declare_TypeDiagnostic(
                kind="unbalanced_braces",
                message="more opening braces than closing braces were found",
                balance=request.brace_balance,
            )
        )
    if errors:
        for chunk in request.chunks:
            for item in _type_declare_chunk_type_diagnostics(chunk, aliases_applied=request.aliases_applied):
                add_unique(item)
    if errors and not diagnostics:
        first = (
            request.chunks[0] if request.chunks else _type_declare_DeclarationChunk(request.decl.strip(), 1, 1, False)
        )
        add_unique(
            _type_declare_TypeDiagnostic(
                kind="parser_error",
                message=f"IDA reported {errors} parser error(s); rerun with smaller declaration batches if needed",
                **first.source_location(),
            )
        )
    return list(diagnostics.values())


def _type_declare_parse_type_declarations(runtime: IdaRuntime, decl: str, *, replace: bool, clang: bool) -> int:
    ida_typeinf = runtime.ida_typeinf
    before = _type_declare_stored_type_snapshot(runtime) if not replace else {}
    if not clang:
        flags = ida_typeinf.PT_REPLACE if replace else 0
        errors = ida_typeinf.idc_parse_types(decl, flags)
    else:
        # HTI_DCL lets Clang replace definitions in place. Deleting them first
        # removes their ordinals and breaks existing type and prototype references.
        errors = _type_declare_parse_type_declarations_with_clang(runtime, decl)
    if not replace:
        after = _type_declare_stored_type_snapshot(runtime)
        changed = sorted(name for name, definition in before.items() if after.get(name) != definition)
        if changed:
            # Both parsers can overwrite existing definitions regardless of
            # PT_REPLACE. The enclosing mutation or bisect undo point restores
            # the whole import, including new types and dependent references.
            raise _type_declare_TypeCollisionError(
                f"type declarations change existing local types: {', '.join(changed)}; use --replace to replace them"
            )
    return errors


def _type_declare_stored_type_snapshot(runtime: IdaRuntime) -> dict[str, tuple[object, ...]]:
    ida_typeinf = runtime.ida_typeinf
    current = ida_typeinf.get_idati()
    snapshot: dict[str, tuple[object, ...]] = {}
    for name in current.type_names:
        # Read the stored definition bytes, field names, comments, and ordinal.
        # tinfo.serialize() can return only a live ordinal reference, and a
        # printed declaration can omit packing and other type attributes.
        definition = ida_typeinf.get_named_type(current, name, ida_typeinf.NTF_TYPE)
        if definition is None:
            raise IdaOperationError(f"failed to snapshot existing local type: {name}")
        snapshot[name] = tuple(definition)
    return snapshot


def _type_declare_parse_type_declarations_with_clang(runtime: IdaRuntime, decl: str) -> int:
    ida_typeinf = runtime.ida_typeinf
    ida_srclang = runtime.ida_srclang
    hti_flags = _type_declare_parse_flags(ida_typeinf, decl)
    errors = ida_srclang.parse_decls_with_parser_ext("clang", None, decl, hti_flags)
    if errors < 0:
        raise IdaOperationError("clang parser is unavailable for type declare")
    return errors


def _type_declare_parse_flags(ida_typeinf: ModuleType, decl: str) -> int:
    hti_flags = ida_typeinf.HTI_DCL | ida_typeinf.HTI_SEMICOLON
    if "::" in decl:
        hti_flags |= ida_typeinf.HTI_RELAXED
    return hti_flags


def _type_declare_test_type_declarations(runtime: IdaRuntime, request: _type_declare_TypeDeclareRequest) -> int:
    decl = request.decl
    ida_typeinf = runtime.ida_typeinf
    current = ida_typeinf.get_idati()
    temporary = ida_typeinf.new_til("idac-type-check", "Temporary declaration validation")
    if temporary is None:
        raise IdaOperationError("failed to allocate a temporary type library for validation")
    try:
        temporary.cc = current.cc
        declared = _type_declare_declared_type_names(request.chunks, include_forward=False)
        referenced = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*", decl))
        dependencies = {}
        for name in sorted(referenced - declared):
            tif = ida_typeinf.tinfo_t()
            if tif.get_named_type(current, name) and tif.get_ordinal() > 0:
                dependencies[name] = tif
        if dependencies:
            # Export together to preserve typedef spellings and shared dependencies.
            support_decl = _named_types_print_type_deps(runtime, dependencies)
            errors = ida_typeinf.parse_decls(
                temporary, support_decl, None, _type_declare_parse_flags(ida_typeinf, support_decl)
            )
            if errors:
                # Some binary-derived types cannot round-trip through IDA's C printer.
                # Discard the partially seeded library before copying these types natively.
                clean = ida_typeinf.new_til("idac-type-check-native", "Temporary declaration validation")
                if clean is None:
                    raise IdaOperationError("failed to allocate a temporary type library for validation")
                ida_typeinf.free_til(temporary)
                temporary = clean
                temporary.cc = current.cc
                ida_typeinf.enable_numbered_types(temporary, True)
                for name in dependencies:
                    if not ida_typeinf.tinfo_t().get_named_type(temporary, name) and not ida_typeinf.copy_named_type(
                        temporary, current, name
                    ):
                        raise IdaOperationError(f"failed to copy type dependency for validation: {name}")
        hti_flags = _type_declare_parse_flags(ida_typeinf, decl)
        if request.clang:
            errors = runtime.ida_srclang.parse_decls_with_parser_ext("clang", temporary, decl, hti_flags)
            if errors < 0:
                raise IdaOperationError("clang parser is unavailable for type check")
            return int(errors)
        return int(ida_typeinf.parse_decls(temporary, decl, None, hti_flags))
    finally:
        ida_typeinf.free_til(temporary)


def _type_declare_declared_type_names(
    chunks: Iterable[_type_declare_DeclarationChunk], *, include_forward: bool = True
) -> set[str]:
    names: set[str] = set()
    for chunk in chunks:
        text = _type_declare_strip_preprocessor_lines(chunk.text)
        forward = _type_declare_forward_declared_type_names(text)
        if forward and not include_forward:
            continue
        names.update(forward)
        names.update(_type_declare_concrete_type_names(text))
        alias = _type_declare_TYPEDEF_FUNC_ALIAS_RE.match(text) or _type_declare_TYPEDEF_SIMPLE_ALIAS_RE.match(text)
        if alias:
            names.add(alias["alias"])
    return names


def _type_declare_forward_declared_type_names(text: str) -> set[str]:
    match = _type_declare_FORWARD_DECL_RE.match(text)
    return {name for name in match.groups() if name} if match else set()


def _type_declare_concrete_type_names(text: str) -> set[str]:
    # Attributes may precede or follow the tag name. Ignore their arguments
    # while recognizing names, without changing the declaration sent to IDA.
    text = re.sub(
        r"\b(?:__declspec|__attribute__|alignas)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)",
        " ",
        text,
    )
    text = re.sub(r"\[\[.*?\]\]", " ", text, flags=re.DOTALL)
    names = {match.group("name") for match in _type_declare_CONCRETE_TYPE_RE.finditer(text)}
    alias_match = _type_declare_TYPEDEF_ALIAS_RE.match(text)
    if alias_match:
        names.update(name for name in alias_match.groups() if name)
    return names


def _type_declare_opaque_by_value_members(
    failing_chunk: _type_declare_DeclarationChunk, *, earlier_chunks: Sequence[_type_declare_DeclarationChunk]
) -> list[_type_declare_BlockingMember]:
    concrete: set[str] = set()
    forward: set[str] = set()
    for chunk in [*earlier_chunks, failing_chunk]:
        text = _type_declare_strip_preprocessor_lines(chunk.text)
        concrete.update(_type_declare_concrete_type_names(text))
        forward.update(_type_declare_forward_declared_type_names(text))
    forward -= concrete
    if not forward:
        return []
    rows: list[_type_declare_BlockingMember] = []
    for raw_stmt in failing_chunk.text.replace("\n", " ").split(";"):
        stmt = raw_stmt.strip()
        if not stmt or any(token in stmt for token in ("*", "&", "(")):
            continue
        if "{" in stmt:
            stmt = stmt.rsplit("{", 1)[-1].strip()
        if "}" in stmt:
            stmt = stmt.split("}", 1)[0].strip()
        if not stmt:
            continue
        match = _type_declare_BY_VALUE_MEMBER_RE.match(stmt)
        if not match:
            continue
        type_name = match.group("type")
        member_name = match.group("name")
        if type_name.lower() in _type_declare_BUILTIN_MEMBER_TYPES or type_name not in forward:
            continue
        rows.append({"type_name": type_name, "member_name": member_name})
    return rows


def _type_declare_bisect_type_declarations(
    chunks: Sequence[_type_declare_DeclarationChunk], trial: Callable[[str, str], int]
) -> _type_declare_TypeDeclareBisectResult:
    if not chunks:
        return {
            "requested": True,
            "supported": False,
            "mode": "ordered_prefix",
            "declaration_count": 0,
            "trials": [],
            "message": "no declarations were available for bisect",
        }
    trials: list[_type_declare_BisectTrial] = []
    low, high = 1, len(chunks)
    try:
        while low < high:
            mid = (low + high) // 2
            errors = trial("\n".join(chunk.text for chunk in chunks[:mid]), f"prefix_{mid}")
            trials.append({"prefix_count": mid, "errors": errors, "success": errors == 0})
            if errors:
                high = mid
            else:
                low = mid + 1
        failing_chunk = chunks[low - 1]
        earlier = chunks[: low - 1]
        # Replay earlier pragmas without importing the declarations that contained them.
        directives = "".join(chunk.directives for chunk in earlier)
        standalone_errors = trial(
            directives + failing_chunk.text,
            "single_decl" if len(chunks) == 1 else f"single_{low}",
        )
    except IdaOperationError as exc:
        return _type_declare_bisect_unavailable_result(chunks, exc, trials=trials)
    diagnostics: list[_type_declare_TypeDiagnostic] = [
        {
            "kind": "bisect_culprit",
            "message": "ordered bisect isolated the first failing declaration",
            **failing_chunk.source_location(),
        }
    ]
    if standalone_errors == 0 and len(chunks) > 1:
        diagnostics.append(
            {
                "kind": "bisect_context_hint",
                "message": (
                    "the isolated declaration imports alone; the failure depends on earlier declarations "
                    "or ordered batch context"
                ),
                **failing_chunk.source_location(),
            }
        )
    blocking_members = _type_declare_opaque_by_value_members(failing_chunk, earlier_chunks=earlier)
    for member in blocking_members:
        diagnostics.append(
            {
                "kind": "opaque_by_value_member_hint",
                "message": (
                    f"by-value member `{member['member_name']}` uses forward-declared or opaque type "
                    f"`{member['type_name']}`; import a concrete placeholder definition first"
                ),
                **failing_chunk.source_location(),
                "construct": member["type_name"],
            }
        )
    return {
        "requested": True,
        "supported": True,
        "mode": "ordered_prefix",
        "declaration_count": len(chunks),
        "trials": trials,
        "message": diagnostics[0]["message"],
        "failing_declaration": {
            "index": low,
            **failing_chunk.source_location(),
            "standalone_errors": standalone_errors,
            "standalone_success": standalone_errors == 0,
        },
        **({"blocking_members": blocking_members} if blocking_members else {}),
        "diagnostics": diagnostics,
    }


def _type_declare_bisect_unavailable_result(
    chunks: Sequence[_type_declare_DeclarationChunk],
    exc: IdaOperationError,
    *,
    trials: list[_type_declare_BisectTrial] | None = None,
) -> _type_declare_BisectUnavailable:
    message = str(exc) or exc.__class__.__name__
    return {
        "requested": True,
        "supported": False,
        "mode": "ordered_prefix",
        "declaration_count": len(chunks),
        **({"trials": trials} if trials is not None else {}),
        "message": message,
        "diagnostics": [{"kind": "bisect_unavailable", "message": message}],
    }


def _type_declare_type_declare_result(
    request: _type_declare_TypeDeclareRequest,
    *,
    errors: int,
    imported_types: Iterable[str] = (),
    replaced_types: Iterable[str] = (),
    bisect: _type_declare_TypeDeclareBisectResult | None = None,
) -> _type_declare_TypeDeclareResult:
    diagnostics = _type_declare_type_declare_diagnostics(request, errors)
    if bisect is not None:
        existing = {(item["kind"], item.get("line"), item["message"]) for item in diagnostics}
        for item in bisect.get("diagnostics", []):
            key = (item["kind"], item.get("line"), item["message"])
            if key in existing:
                continue
            diagnostics.append(item)
            existing.add(key)
    return {
        "errors": errors,
        "replace": request.replace,
        "aliases_applied": request.aliases_applied,
        "diagnostics": diagnostics,
        "imported_types": sorted(imported_types),
        "replaced_types": sorted(replaced_types),
        "declaration_count": len(request.chunks),
        "success": errors == 0,
        "bisect": bisect,
    }


def _type_declare_preview_snapshot(
    context: OperationContext, request: _type_declare_TypeDeclareRequest
) -> _type_declare_TypeDeclarePreviewSnapshot:
    runtime = context.runtime
    names = runtime.list_named_types()
    current = _type_declare_named_type_map(names)
    declared_names = _type_declare_declared_type_names(request.chunks)
    return _type_declare_TypeDeclarePreviewSnapshot(
        type_count=len(names),
        class_count=len(runtime.list_named_classes()),
        declarations={name: current.get(name) for name in sorted(declared_names)},
    )


def _type_declare_type_declare(
    context: OperationContext, request: _type_declare_TypeDeclareRequest
) -> _type_declare_TypeDeclareResult:
    runtime = context.runtime
    parse = partial(_type_declare_parse_type_declarations, runtime, replace=request.replace, clang=request.clang)
    if request.bisect:

        def trial(decl: str, label: str) -> int:
            with ida_undo_restore_point(
                runtime,
                action_name=f"idac_type_declare_{label}",
                label=f"idac type declare {label}",
                unavailable_message="type declare bisect requires IDA undo support",
                restore_error_message="type declare bisect could not restore the trial import via undo",
            ):
                return parse(decl)

        try:
            errors = trial(request.decl, "full")
        except _type_declare_TypeCollisionError:
            raise
        except IdaOperationError as exc:
            bisect = _type_declare_bisect_unavailable_result(request.chunks, exc)
            return _type_declare_type_declare_result(request, errors=1, bisect=bisect)
        if errors:
            bisect = _type_declare_bisect_type_declarations(request.chunks, trial)
            return _type_declare_type_declare_result(request, errors=errors, bisect=bisect)

    before = _type_declare_named_types_snapshot(runtime)
    errors = parse(request.decl)
    after = _type_declare_named_types_snapshot(runtime)
    return _type_declare_type_declare_result(
        request,
        errors=errors,
        imported_types=after.keys() - before.keys(),
        replaced_types=(name for name in after.keys() & before.keys() if before[name] != after[name]),
    )


def _type_declare_type_declare_check(
    context: OperationContext, request: _type_declare_TypeDeclareRequest
) -> _type_declare_TypeDeclareResult:
    errors = _type_declare_test_type_declarations(context.runtime, request)
    return {**_type_declare_type_declare_result(request, errors=errors), "check": True}


# ---- Class operations ----


@dataclass(frozen=True)
class _classes_ClassCandidatesRequest:
    matches: TextMatcher
    kinds: frozenset[str]


@dataclass(frozen=True)
class _classes_ClassFieldsRequest(_NamedTypeRequest):
    derived_only: bool


@dataclass(frozen=True)
class _classes_ClassVtableRequest(_NamedTypeRequest):
    runtime: bool


def _classes_parse_candidates(params: Params) -> _classes_ClassCandidatesRequest:
    kinds = frozenset(text for item in _param_items(params, "kinds") if (text := str(item)))
    return _classes_ClassCandidatesRequest(
        matches=matcher_from_params(params),
        kinds=kinds,
    )


def _classes_parse_fields(params: Params) -> _classes_ClassFieldsRequest:
    return _classes_ClassFieldsRequest(
        name=require_str(params.get("name"), field="class name"), derived_only=bool(params.get("derived_only"))
    )


def _classes_parse_class_vtable(params: Params) -> _classes_ClassVtableRequest:
    return _classes_ClassVtableRequest(
        name=require_str(params.get("name"), field="class name"), runtime=bool(params.get("runtime"))
    )


def _classes_iter_udt_members(runtime: IdaRuntime, tif, *, expand_bases: bool, base_offset_bits: int = 0):
    for member in runtime.udt_members(tif):
        offset_bits = base_offset_bits + int(member.offset)
        if member.is_baseclass():
            if expand_bases:
                base_name = member.type.get_type_name() or member.type.dstr()
                base_tif = runtime.find_named_type(base_name or "")
                if base_tif is not None:
                    yield from _classes_iter_udt_members(
                        runtime, base_tif, expand_bases=True, base_offset_bits=offset_bits
                    )
            continue
        yield (offset_bits, member)


def _classes_walk_graph(name: str, edges: dict[str, list[str]]) -> list[str]:
    queue = deque(edges[name])
    visited: dict[str, None] = {}
    while queue:
        current = queue.popleft()
        if current in edges and current not in visited:
            visited[current] = None
            queue.extend(edges[current])
    return list(visited)


def _classes_vtable_header(runtime: IdaRuntime, table_ea: int, symbol_name: str, *, ptr_size: int):
    ida_name = runtime.ida_name
    if _classes_looks_like_itanium_vtable(runtime, table_ea, symbol_name):
        typeinfo_ea = runtime.read_pointer(table_ea + ptr_size)
        return (
            "itanium",
            table_ea + ptr_size * 2,
            [
                {
                    "index": 0,
                    "address": hex(table_ea),
                    "value": hex(runtime.read_pointer(table_ea)),
                    "name": "offset_to_top",
                },
                {
                    "index": 1,
                    "address": hex(table_ea + ptr_size),
                    "value": hex(typeinfo_ea),
                    "name": "typeinfo",
                    "symbol": ida_name.get_name(typeinfo_ea) or "",
                    "demangled": runtime.demangle_name(ida_name.get_name(typeinfo_ea) or ""),
                },
            ],
        )
    if symbol_name.startswith("??_7"):
        return ("msvc", table_ea, [])
    return ("unknown", table_ea, [])


def _classes_flatten_class_fields(runtime: IdaRuntime, tif, *, derived_only: bool) -> list[dict[str, Any]]:
    fields: list[dict[str, Any]] = []
    for offset_bits, member in _classes_iter_udt_members(runtime, tif, expand_bases=not derived_only):
        if member.is_method():
            continue
        fields.append(
            {
                "name": member.name or "",
                "offset_bits": offset_bits,
                "offset": offset_bits // 8,
                "size_bits": member.size,
                "size": member.size // 8 if member.size else None,
                "type": member.type.dstr() or runtime.tinfo_decl(member.type, multi=False),
                "is_vftable": member.is_vftable(),
            }
        )
    fields.sort(key=lambda item: (item["offset"], item["name"]))
    return fields


def _classes_vtable_members(runtime: IdaRuntime, vtable_tif) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for index, (offset_bits, member) in enumerate(_classes_iter_udt_members(runtime, vtable_tif, expand_bases=True)):
        rows.append(
            {
                "index": index,
                "offset_bits": offset_bits,
                "offset": offset_bits // 8,
                "slot": runtime.vtable_slot(offset_bits),
                "name": member.name or "",
                "type": member.type.dstr() or runtime.tinfo_decl(member.type, multi=False),
                "comment": member.cmt or "",
            }
        )
    rows.sort(key=lambda item: (item["slot"], item["name"]))
    return rows


def _classes_looks_like_itanium_vtable(runtime: IdaRuntime, ea: int, symbol_name: str) -> bool:
    if is_vtable_symbol_name(symbol_name) and (not symbol_name.startswith("??_7")):
        return True
    ida_name = runtime.ida_name
    ptr_size = runtime.pointer_size()
    first = runtime.read_pointer(ea)
    second = runtime.read_pointer(ea + ptr_size)
    second_name = ida_name.get_name(second) or ""
    return first == 0 and str(second_name).startswith(("__ZTI", "_ZTI"))


VtableStopReason = Literal["null_target", "rtti_boundary", "non_function_target", "slot_limit"]


def _classes_runtime_vtable_members(
    runtime: IdaRuntime, slot_ea: int, *, slot_limit: int, ptr_size: int
) -> tuple[list[dict[str, object]], VtableStopReason]:
    ida_name = runtime.ida_name
    ida_bytes = runtime.ida_bytes
    ida_funcs = runtime.ida_funcs
    rows: list[dict[str, object]] = []
    for slot in range(max(1, slot_limit)):
        entry_ea = slot_ea + slot * ptr_size
        target = runtime.read_pointer(entry_ea)
        if target == 0:
            return rows, "null_target"
        name = ida_name.get_name(target) or ""
        if name.startswith(RTTI_SYMBOL_PREFIXES):
            return rows, "rtti_boundary"
        if not ida_bytes.is_code(ida_bytes.get_flags(target)) and ida_funcs.get_func(target) is None:
            return rows, "non_function_target"
        rows.append(
            {
                "slot": slot,
                "entry_address": hex(entry_ea),
                "target": hex(target),
                "name": name,
                "demangled": runtime.demangle_name(name),
                "is_code": True,
            }
        )
    return rows, "slot_limit"


def _classes_raw_vtable_dump(runtime: IdaRuntime, identifier: str, *, slot_limit: int = 64) -> dict[str, Any]:
    table_ea = runtime.resolve_address(identifier)
    symbol_name = runtime.ida_name.get_name(table_ea) or str(identifier)
    demangled = runtime.demangle_name(symbol_name)
    ptr_size = runtime.pointer_size()
    abi, slot_ea, header = _classes_vtable_header(runtime, table_ea, symbol_name, ptr_size=ptr_size)
    members, stop_reason = _classes_runtime_vtable_members(runtime, slot_ea, slot_limit=slot_limit, ptr_size=ptr_size)
    return {
        "identifier": identifier,
        "kind": "raw_vtable",
        "abi": abi,
        "table_address": hex(table_ea),
        "slot_address": hex(slot_ea),
        "symbol": symbol_name,
        "demangled_symbol": demangled,
        "header": header,
        "slot_count": len(members),
        "members": members,
        "stop_reason": stop_reason,
    }


def _classes_raise_non_materialized_class_error(runtime: IdaRuntime, name: str, tif) -> Never:
    kind = runtime.classify_tinfo(tif)
    if kind in {"struct", "union"}:
        raise IdaOperationError(
            f"type `{name}` exists as a {kind}, but is not class-materialized in local types; "
            + _classes_class_materialization_hint(runtime, name)
        )
    raise IdaOperationError(f"type `{name}` exists as `{kind}`, but is not class-materialized in local types")


def _classes_class_materialization_hint(runtime: IdaRuntime, name: str) -> str:
    hints = [
        f"try `type show {name}`",
        f"`type class candidates {name}`",
        "then import a concrete class layout with `type declare --replace`",
    ]
    evidence = _classes_symbol_evidence(runtime, name)
    if evidence:
        hints.append("symbol evidence: " + ", ".join(evidence))
    return "; ".join(hints)


def _classes_symbol_evidence(runtime: IdaRuntime, name: str) -> list[str]:
    symbols: list[SymbolCandidate] = []
    with suppress_recoverable_ida_errors():
        symbols = runtime.find_symbols(matches=partial(text_matches, pattern=name, ignore_case=True))
    counts = Counter(item["kind"] for item in symbols)
    return [
        f"{count} {label} symbol(s)"
        for count, label in (
            (counts["vtable_symbol"], "vtable"),
            (counts["typeinfo_symbol"] + counts["typeinfo_name_symbol"], "RTTI"),
            (counts["function_symbol"], "function"),
        )
        if count
    ]


def _classes_require_class_tinfo(runtime: IdaRuntime, name: str):
    tif = runtime.find_named_type(name)
    if tif is None:
        raise IdaOperationError(f"class not found: {name}")
    if not runtime.is_class_tinfo(tif):
        _classes_raise_non_materialized_class_error(runtime, name, tif)
    return tif


def _classes_class_list(context: OperationContext, matches: TextMatcher) -> list[ClassSummary]:
    return context.runtime.list_named_classes(matches=matches)


def _classes_class_candidates(
    context: OperationContext, request: _classes_ClassCandidatesRequest
) -> list[LocalTypeCandidate | SymbolCandidate]:
    runtime = context.runtime
    candidates: dict[tuple[str, str, str], LocalTypeCandidate | SymbolCandidate] = {}
    for row in runtime.list_named_types(matches=request.matches):
        if not request.kinds or "local_type" in request.kinds:
            candidates.setdefault(
                ("local_type", row["name"], ""),
                {
                    "kind": "local_type",
                    "name": row["name"],
                    "decl": row["decl"],
                    "type_kind": row["kind"],
                },
            )
    for symbol in runtime.find_symbols(matches=request.matches):
        if not request.kinds or symbol["kind"] in request.kinds:
            candidates.setdefault((symbol["kind"], symbol["name"], symbol["address"]), symbol)
    return sorted(candidates.values(), key=lambda item: (item["kind"], item["name"].lower()))


def _classes_class_show(context: OperationContext, request: _NamedTypeRequest) -> dict[str, Any]:
    runtime = context.runtime
    tif = _classes_require_class_tinfo(runtime, request.name)
    return {
        **runtime.class_summary(tif, name=request.name, decl_multi=True),
        "members": _classes_flatten_class_fields(runtime, tif, derived_only=False),
    }


def _classes_class_hierarchy(context: OperationContext, request: _NamedTypeRequest) -> dict[str, Any]:
    runtime = context.runtime
    name = request.name
    bases = {row["name"]: row["bases"] for row in runtime.list_named_classes()}
    if name not in bases:
        tif = runtime.find_named_type(name)
        if tif is not None and (not runtime.is_class_tinfo(tif)):
            _classes_raise_non_materialized_class_error(runtime, name, tif)
        raise IdaOperationError(f"class not found: {name}")
    children: dict[str, list[str]] = {node: [] for node in bases}
    for child, parents in bases.items():
        for parent in parents:
            if parent in children:
                children[parent].append(child)
    for siblings in children.values():
        siblings.sort(key=str.lower)
    return {
        "name": name,
        "bases": bases[name],
        "derived": children[name],
        "ancestors": _classes_walk_graph(name, bases),
        "descendants": _classes_walk_graph(name, children),
    }


def _classes_class_fields(context: OperationContext, request: _classes_ClassFieldsRequest) -> dict[str, Any]:
    runtime = context.runtime
    tif = _classes_require_class_tinfo(runtime, request.name)
    return {
        "name": request.name,
        "kind": "class_fields",
        "derived_only": request.derived_only,
        "fields": _classes_flatten_class_fields(runtime, tif, derived_only=request.derived_only),
    }


def _classes_class_vtable(context: OperationContext, request: _classes_ClassVtableRequest) -> dict[str, Any]:
    runtime = context.runtime
    tif = _classes_require_class_tinfo(runtime, request.name)
    vtable_name = runtime.class_vtable_type_name(tif)
    vtable_tif = runtime.find_named_type(vtable_name) if vtable_name else None
    identifier = runtime.class_runtime_vtable_identifier(tif, name=request.name) if request.runtime else None
    if vtable_tif is None and identifier is None:
        raise IdaOperationError(f"class has no vtable type: {request.name}")
    payload: dict[str, Any] = {
        "name": request.name,
        "kind": "class_vtable",
        "vtable_type": vtable_name if vtable_tif is not None else None,
        "decl": runtime.tinfo_decl(vtable_tif, name=vtable_name, multi=True) if vtable_tif is not None else None,
        "members": _classes_vtable_members(runtime, vtable_tif) if vtable_tif is not None else [],
    }
    if identifier is not None:
        payload["runtime_vtable"] = _classes_raw_vtable_dump(runtime, identifier)
    return payload


# ---- Miscellaneous operations ----


@dataclass(frozen=True)
class _misc_ReanalyzeRequest:
    identifier: str
    end: str | None = None


@dataclass(frozen=True)
class _misc_ReanalyzeRangeResult:
    mode: Literal["address", "range"]
    start: str
    end: str
    waited: bool


@dataclass(frozen=True)
class _misc_ReanalyzeFunctionResult:
    mode: Literal["function"]
    function: str
    start: str
    end: str
    waited: bool


def _misc_parse_reanalyze(params: Params) -> _misc_ReanalyzeRequest:
    return _misc_ReanalyzeRequest(
        identifier=require_str(params.get("identifier"), field="identifier"), end=optional_str(params.get("end"))
    )


def _misc_reanalyze(
    context: OperationContext, request: _misc_ReanalyzeRequest
) -> _misc_ReanalyzeRangeResult | _misc_ReanalyzeFunctionResult:
    runtime = context.runtime
    ida_auto = runtime.ida_auto
    ida_funcs = runtime.ida_funcs
    if request.end is not None:
        start_ea = runtime.resolve_address(request.identifier)
        end_ea = runtime.resolve_address(request.end)
        if end_ea <= start_ea:
            raise IdaOperationError("reanalyze range end must be greater than the start")
        ida_auto.plan_and_wait(start_ea, end_ea, True)
        return _misc_ReanalyzeRangeResult(mode="range", start=hex(start_ea), end=hex(end_ea), waited=True)
    try:
        func = runtime.resolve_function(request.identifier)
    except IdaOperationError:
        ea = runtime.resolve_address(request.identifier)
        ida_auto.plan_and_wait(ea, ea + 1, True)
        return _misc_ReanalyzeRangeResult(mode="address", start=hex(ea), end=hex(ea + 1), waited=True)
    ea = func.start_ea
    ida_funcs.reanalyze_function(func)
    ida_auto.auto_wait()
    return _misc_ReanalyzeFunctionResult(
        mode="function", function=ida_funcs.get_func_name(ea), start=hex(ea), end=hex(func.end_ea), waited=True
    )


# ---- Operation registry and dispatch ----

_BOOKMARK_PREVIEW = UndoPreview(capture=_bookmarks_read_slot)
_COMMENT_PREVIEW = RollbackPreview(capture=_comments_comment_view, rollback=_comments_restore_comment)
_LOCAL_PREVIEW = UndoPreview(capture=_locals_local_list, cleanup=_locals_cleanup_local_preview)
_STRUCT_PREVIEW = UndoPreview(capture=_named_types_struct_view)
_ENUM_PREVIEW = UndoPreview(capture=_named_types_enum_view)

_OPERATION_SPECS = (
    OperationSpec(name="database_info", parse=_no_params, run=_database_database_info),
    OperationSpec(name="segment_list", parse=_segments_parse_segment_list, run=_segments_segment_list),
    OperationSpec(name="function_list", parse=_functions_parse_function_list, run=_functions_function_list),
    OperationSpec(name="function_show", parse=_parse_identifier, run=_functions_function_show),
    OperationSpec(name="function_frame", parse=_parse_identifier, run=partial(_functions_inspect_frame, view="frame")),
    OperationSpec(
        name="function_stackvars", parse=_parse_identifier, run=partial(_functions_inspect_frame, view="stackvars")
    ),
    OperationSpec(name="function_callers", parse=_parse_identifier, run=_functions_function_callers),
    OperationSpec(name="function_callees", parse=_parse_identifier, run=_functions_function_callees),
    OperationSpec(name="disasm", parse=_parse_identifier, run=_functions_disasm),
    OperationSpec(name="disasm_range", parse=_functions_parse_disasm_range, run=_functions_disasm_range),
    OperationSpec(name="decompile", parse=_functions_parse_decompile, run=_functions_decompile),
    OperationSpec(name="ctree", parse=_functions_parse_ctree, run=_functions_ctree),
    OperationSpec(name="search_bytes", parse=_search_parse_search_bytes, run=_search_search_bytes),
    OperationSpec(name="xrefs", parse=_parse_identifier, run=_search_xrefs),
    OperationSpec(name="strings", parse=_search_parse_strings, run=_search_strings),
    OperationSpec(
        name="string_list", parse=lambda params: optional_str(params.get("segment")), run=_search_string_list
    ),
    OperationSpec(name="imports", parse=lambda params: bool(params.get("demangle")), run=_search_imports),
    OperationSpec(
        name="bookmark_get",
        parse=partial(optional_param_int, key="slot", label="bookmark slot", minimum=0),
        run=_bookmarks_get_bookmark,
    ),
    OperationSpec(
        name="bookmark_add",
        parse=RuntimeParams(partial(_bookmarks_resolve_write, add=True)),
        run=_bookmarks_apply_change,
        mutation=_BOOKMARK_PREVIEW,
        unchanged=_bookmarks_unchanged,
    ),
    OperationSpec(
        name="bookmark_set",
        parse=RuntimeParams(_bookmarks_resolve_write),
        run=_bookmarks_apply_change,
        mutation=_BOOKMARK_PREVIEW,
        unchanged=_bookmarks_unchanged,
    ),
    OperationSpec(
        name="bookmark_delete",
        parse=RuntimeParams(_bookmarks_resolve_delete),
        run=_bookmarks_apply_change,
        mutation=_BOOKMARK_PREVIEW,
        unchanged=_bookmarks_unchanged,
    ),
    OperationSpec(name="comment_get", parse=_comments_parse_lookup, run=_comments_comment_view),
    OperationSpec(
        name="comment_set",
        parse=_comments_parse_change,
        run=_comments_change_comment,
        mutation=_COMMENT_PREVIEW,
    ),
    OperationSpec(
        name="comment_delete",
        parse=partial(_comments_parse_change, delete=True),
        run=_comments_change_comment,
        mutation=_COMMENT_PREVIEW,
    ),
    OperationSpec(
        name="name_set",
        parse=RuntimeParams(_names_resolve_name_set),
        run=_names_set_name,
        mutation=RollbackPreview(
            capture=_names_name_state,
            rollback=_names_restore_name,
        ),
    ),
    OperationSpec(name="local_list", parse=_parse_identifier, run=_locals_local_list),
    OperationSpec(
        name="local_rename",
        parse=partial(_locals_parse_edit, action="rename"),
        run=_locals_local_edit,
        mutation=_LOCAL_PREVIEW,
    ),
    OperationSpec(
        name="local_retype",
        parse=partial(_locals_parse_edit, action="retype"),
        run=_locals_local_edit,
        mutation=_LOCAL_PREVIEW,
    ),
    OperationSpec(
        name="local_update",
        parse=partial(_locals_parse_edit, action="update"),
        run=_locals_local_edit,
        mutation=_LOCAL_PREVIEW,
    ),
    OperationSpec(
        name="local_apply_plan",
        parse=_locals_parse_local_apply_plan,
        run=_locals_local_apply_plan,
        mutation=_LOCAL_PREVIEW,
    ),
    OperationSpec(name="proto_get", parse=_parse_identifier, run=_prototypes_prototype_view),
    OperationSpec(name="proto_check", parse=_prototypes_parse_proto_check, run=_prototypes_proto_check),
    OperationSpec(
        name="proto_set",
        parse=_prototypes_parse_proto_set,
        run=_prototypes_proto_set,
        mutation=UndoPreview(
            capture=_prototypes_prototype_view,
        ),
    ),
    OperationSpec(name="type_list", parse=partial(matcher_from_params, strip=True), run=_named_types_type_list),
    OperationSpec(name="type_show", parse=_named_types_parse_show, run=_named_types_type_show),
    OperationSpec(name="type_deps", parse=_named_types_parse_show, run=_named_types_type_deps),
    OperationSpec(
        name="type_declare",
        parse=_type_declare_parse_request,
        run=_type_declare_type_declare,
        mutation=UndoPreview(
            capture=_type_declare_preview_snapshot,
        ),
    ),
    OperationSpec(
        name="type_declare_check",
        parse=_type_declare_parse_check_request,
        run=_type_declare_type_declare_check,
    ),
    OperationSpec(name="class_list", parse=partial(matcher_from_params, strip=True), run=_classes_class_list),
    OperationSpec(name="class_candidates", parse=_classes_parse_candidates, run=_classes_class_candidates),
    OperationSpec(
        name="class_show", parse=partial(_named_types_parse_show, field="class name"), run=_classes_class_show
    ),
    OperationSpec(
        name="class_hierarchy", parse=partial(_named_types_parse_show, field="class name"), run=_classes_class_hierarchy
    ),
    OperationSpec(name="class_fields", parse=_classes_parse_fields, run=_classes_class_fields),
    OperationSpec(name="class_vtable", parse=_classes_parse_class_vtable, run=_classes_class_vtable),
    OperationSpec(
        name="struct_list",
        parse=partial(matcher_from_params, strip=True),
        run=partial(_named_types_type_list, kinds=("struct", "union")),
    ),
    OperationSpec(
        name="struct_show", parse=partial(_named_types_parse_show, field="struct name"), run=_named_types_struct_view
    ),
    OperationSpec(
        name="struct_field_set",
        parse=_named_types_parse_struct_field_set,
        run=_named_types_edit_struct,
        mutation=_STRUCT_PREVIEW,
    ),
    OperationSpec(
        name="struct_field_rename",
        parse=_named_types_parse_struct_field_rename,
        run=_named_types_edit_struct,
        mutation=_STRUCT_PREVIEW,
    ),
    OperationSpec(
        name="struct_field_delete",
        parse=_named_types_parse_struct_field_delete,
        run=_named_types_edit_struct,
        mutation=_STRUCT_PREVIEW,
    ),
    OperationSpec(
        name="enum_list",
        parse=partial(matcher_from_params, strip=True),
        run=partial(_named_types_type_list, kinds=("enum",)),
    ),
    OperationSpec(
        name="enum_show", parse=partial(_named_types_parse_show, field="enum name"), run=_named_types_enum_view
    ),
    OperationSpec(
        name="enum_member_set",
        parse=_named_types_parse_enum_member_set,
        run=_named_types_edit_enum,
        mutation=_ENUM_PREVIEW,
    ),
    OperationSpec(
        name="enum_member_rename",
        parse=_named_types_parse_enum_member_rename,
        run=_named_types_edit_enum,
        mutation=_ENUM_PREVIEW,
    ),
    OperationSpec(
        name="enum_member_delete",
        parse=_named_types_parse_enum_member_delete,
        run=_named_types_edit_enum,
        mutation=_ENUM_PREVIEW,
    ),
    OperationSpec(name="reanalyze", parse=_misc_parse_reanalyze, run=_misc_reanalyze, mutation="no_preview"),
)
_OPERATIONS = MappingProxyType({spec.name: spec for spec in _OPERATION_SPECS})
if len(_OPERATIONS) != len(_OPERATION_SPECS):
    raise RuntimeError("duplicate remote operation name")
SUPPORTED_OPERATIONS = tuple(_OPERATIONS)
MUTATING_OPERATIONS = tuple(name for name, spec in _OPERATIONS.items() if spec.mutation is not None)


def dispatch(db: object, op: str, params: dict[str, object], preview: bool) -> JsonValue:
    """Execute one idac operation in the active Nexus database interpreter."""

    del db  # Nexus binds the active ida-domain Database; IDAPython owns the APIs below.
    if not isinstance(op, str) or not op:
        raise IdaOperationError("operation name is required")
    if not isinstance(params, Mapping):
        raise IdaOperationError("operation parameters must be an object")
    if not isinstance(preview, bool):
        raise IdaOperationError("preview must be a boolean")
    if "preview" in params:
        raise IdaOperationError("preview must be passed as the dispatch argument")
    operation = _OPERATIONS.get(op)
    if operation is None:
        raise IdaOperationError(f"unsupported operation: {op}")

    restoration = _RESTORE_FAILURE.set(None)
    try:
        try:
            result = operation.execute(OperationContext(IdaRuntime(), preview=preview), params)
            if (restore_error := _RESTORE_FAILURE.get()) is not None:
                raise restore_error
            return payload_from_model(result)
        except BaseException as exc:
            if preview or operation.mutation is None or _RESTORE_FAILURE.get() is None:
                raise
            # Nexus translates arbitrary remote exceptions to execution_failed.
            # Carry the restoration outcome separately from that generic error code.
            return {
                "idac_restore_failed": str(exc) or type(exc).__name__,
                "traceback": "".join(traceback.format_exception(exc)),
            }
    finally:
        _RESTORE_FAILURE.reset(restoration)
