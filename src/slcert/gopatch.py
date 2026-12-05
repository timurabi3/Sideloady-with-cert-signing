#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
gopatch
~~~~~~~
Mach-O + Go `pclntab` helpers used to patch the Go-based Sideloadly (0.80+).

Everything is located **by Go function name** (pclntab survives stripping) and then
verified against expected instruction patterns, so the patcher refuses to touch a
build whose code shape has changed instead of writing to a stale offset.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Optional, Tuple

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_X86_64 = 0x01000007
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_CODE_SIGNATURE = 0x1D


class PatchError(RuntimeError):
    """The binary does not look like a build this patcher understands."""


class Section:
    def __init__(self, segment: str, name: str, addr: int, size: int, offset: int) -> None:
        self.segment, self.name, self.addr, self.size, self.offset = segment, name, addr, size, offset

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<{self.segment},{self.name} {self.addr:#x}+{self.size:#x}>"


class MachO:
    """A thin x86_64 Mach-O image held as a mutable byte buffer."""

    def __init__(self, data: bytes) -> None:
        self.data = bytearray(data)
        magic, cputype = struct.unpack_from("<II", self.data, 0)
        if magic != MH_MAGIC_64 or cputype != CPU_TYPE_X86_64:
            raise PatchError("expected a thin x86_64 Mach-O executable")
        self.sections: List[Section] = []
        self.load_dylibs: List[str] = []
        ncmds = struct.unpack_from("<I", self.data, 16)[0]
        off = 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", self.data, off)
            if cmd == LC_SEGMENT_64:
                seg = bytes(self.data[off + 8 : off + 24]).rstrip(b"\0").decode()
                nsects = struct.unpack_from("<I", self.data, off + 64)[0]
                s = off + 72
                for _i in range(nsects):
                    name = bytes(self.data[s : s + 16]).rstrip(b"\0").decode()
                    addr, ssize, foff = struct.unpack_from("<QQI", self.data, s + 32)
                    self.sections.append(Section(seg, name, addr, ssize, foff))
                    s += 80
            elif cmd == LC_LOAD_DYLIB:
                name_off = struct.unpack_from("<I", self.data, off + 8)[0]
                raw = bytes(self.data[off + name_off : off + size])
                self.load_dylibs.append(raw.split(b"\0", 1)[0].decode())
            off += size

    # -- address helpers -------------------------------------------------
    def section(self, segment: Optional[str], name: str) -> Section:
        for sec in self.sections:
            if sec.name == name and (segment is None or sec.segment == segment):
                return sec
        raise PatchError(f"missing section {segment or '*'},{name}")

    def section_of(self, va: int) -> Optional[Section]:
        for sec in self.sections:
            if sec.addr <= va < sec.addr + sec.size:
                return sec
        return None

    def file_offset(self, va: int) -> int:
        sec = self.section_of(va)
        if sec is None or sec.offset == 0:
            raise PatchError(f"address {va:#x} has no file backing")
        return sec.offset + (va - sec.addr)

    def read(self, va: int, size: int) -> bytes:
        off = self.file_offset(va)
        return bytes(self.data[off : off + size])

    def write(self, va: int, payload: bytes) -> None:
        off = self.file_offset(va)
        self.data[off : off + len(payload)] = payload

    def u64(self, va: int) -> int:
        return struct.unpack("<Q", self.read(va, 8))[0]

    def in_text(self, va: int) -> bool:
        sec = self.section_of(va)
        return sec is not None and sec.segment == "__TEXT" and sec.name == "__text"

    # -- load commands ---------------------------------------------------
    def add_load_dylib(self, path: str) -> None:
        """Append an LC_LOAD_DYLIB using the zero padding after the load commands."""
        if path in self.load_dylibs:
            raise PatchError(f"{path} is already loaded: this bundle is already patched")
        ncmds, sizeofcmds = struct.unpack_from("<II", self.data, 16)
        end = 32 + sizeofcmds
        name = path.encode() + b"\0"
        cmdsize = (24 + len(name) + 7) & ~7
        first_content = min(s.offset for s in self.sections if s.offset)
        # Keep 64 spare bytes so `codesign` can still add LC_CODE_SIGNATURE.
        if end + cmdsize + 64 > first_content or any(self.data[end : end + cmdsize + 64]):
            raise PatchError("not enough header padding for a new load command")
        cmd = struct.pack("<IIIIII", LC_LOAD_DYLIB, cmdsize, 24, 2, 0x10000, 0x10000)
        cmd += name + b"\0" * (cmdsize - 24 - len(name))
        self.data[end : end + cmdsize] = cmd
        struct.pack_into("<II", self.data, 16, ncmds + 1, sizeofcmds + cmdsize)
        self.load_dylibs.append(path)


class GoFuncs:
    """Function table parsed from `__gopclntab` (Go 1.20+ layout)."""

    def __init__(self, macho: MachO) -> None:
        sec = macho.section(None, "__gopclntab")  # __DATA_CONST on current builds
        blob = bytes(macho.data[sec.offset : sec.offset + sec.size])
        magic = struct.unpack_from("<I", blob, 0)[0]
        if magic != 0xFFFFFFF1:
            raise PatchError(f"unsupported pclntab magic {magic:#x} (need Go 1.20+)")
        nfunc, _nfiles, text_start, name_off, _cu, _files, _pctab, pcln_off = struct.unpack_from(
            "<8Q", blob, 8
        )
        if text_start == 0:
            text_start = macho.section("__TEXT", "__text").addr
        entries: List[Tuple[int, str]] = []
        for i in range(nfunc):
            entry_off, func_off = struct.unpack_from("<II", blob, pcln_off + 8 * i)
            n_off = struct.unpack_from("<i", blob, pcln_off + func_off + 4)[0]
            start = name_off + n_off
            name = blob[start : blob.index(b"\0", start)].decode("utf-8", "replace")
            entries.append((text_start + entry_off, name))
        last_end = text_start + struct.unpack_from("<I", blob, pcln_off + 8 * nfunc)[0]
        self.ranges: Dict[str, Tuple[int, int]] = {}
        for i, (start, name) in enumerate(entries):
            end = entries[i + 1][0] if i + 1 < len(entries) else last_end
            self.ranges[name] = (start, end)

    def get(self, name: str) -> Tuple[int, int]:
        if name in self.ranges:
            return self.ranges[name]
        matches = [rng for n, rng in self.ranges.items() if n.endswith(name)]
        if len(matches) != 1:
            raise PatchError(f"Go function {name!r}: expected exactly one match, found {len(matches)}")
        return matches[0]


# ---------------------------------------------------------------------------
# Auto-update removal
# ---------------------------------------------------------------------------
# Every update path starts in `updating.CheckForUpdates`; the others are stubbed
# as defence in depth. Returning all-zero result registers means
# "(updateAvailable=false, err=nil)" in Go's register ABI.
UPDATER_FUNCTIONS = (
    "sideloadly/updating.CheckForUpdates",
    "sideloadly/updating.CheckAndUpdate",
    "sideloadly/updating.FullUpdate",
    "sideloadly/updating/channel.InstallFull",
    "sideloadly/updating/channel.(*Manifest).DownloadInstaller",
    "go-selfupdate/selfupdate.(*Updater).Run",
    "go-selfupdate/selfupdate.Updater.UpdateAvailable",
)
#   xor eax,eax; xor ebx,ebx; xor ecx,ecx; xor edi,edi; xor esi,esi; ret
RETURN_ZEROS = bytes.fromhex("31c031db31c931ff31f6c3")
GO_PROLOGUES = (
    bytes.fromhex("4c8da424"),  # lea r12, [rsp-disp32]
    bytes.fromhex("4c8d6424"),  # lea r12, [rsp-disp8]
    bytes.fromhex("493b6610"),  # cmp rsp, [r14+0x10]
)


def stub_function(macho: MachO, funcs: GoFuncs, name: str) -> None:
    """Make a Go function return zero values (verified prologue only)."""
    start, end = funcs.get(name)
    head = macho.read(start, len(RETURN_ZEROS))
    if head == RETURN_ZEROS:
        return
    if not head.startswith(GO_PROLOGUES):
        raise PatchError(f"{name}: unexpected prologue {head.hex()} — refusing to patch")
    if end - start < len(RETURN_ZEROS):
        raise PatchError(f"{name}: function too small to patch")
    macho.write(start, RETURN_ZEROS)


def is_stubbed(macho: MachO, funcs: GoFuncs, name: str) -> bool:
    return macho.read(funcs.get(name)[0], len(RETURN_ZEROS)) == RETURN_ZEROS


def disable_auto_update(macho: MachO, funcs: GoFuncs) -> List[str]:
    for name in UPDATER_FUNCTIONS:
        stub_function(macho, funcs, name)
    return list(UPDATER_FUNCTIONS)


# Sideloadly installs to *this Mac* (Apple Silicon target) from Go, after the
# engine returns. TEST builds stub it so a test can never install anything here.
MAC_INSTALLER = "sideloadly/natif/flow.m1ConvertAndInstall"


def updater_is_disabled(macho: MachO, funcs: GoFuncs) -> bool:
    return all(is_stubbed(macho, funcs, n) for n in UPDATER_FUNCTIONS)


# ---------------------------------------------------------------------------
# Engine hook offsets (consumed by the injected dylib, which re-verifies them)
# ---------------------------------------------------------------------------
def _rip_target(code: bytes, base: int, index: int, length: int, disp_at: int) -> int:
    disp = struct.unpack_from("<i", code, index + disp_at)[0]
    return base + index + length + disp


def _find_all(code: bytes, pattern: bytes) -> List[int]:
    hits, i = [], code.find(pattern)
    while i != -1:
        hits.append(i)
        i = code.find(pattern, i + 1)
    return hits


def _cgo_slot(macho: MachO, funcs: GoFuncs, symbol: str) -> Dict[str, int]:
    """`_Cfunc_X` loads a data pointer (`mov rax,[rip+d]`) to its C wrapper."""
    start, end = funcs.get(f"sideloadly/natif._Cfunc_{symbol}")
    code = macho.read(start, end - start)
    i = code.find(bytes.fromhex("488b05"))
    if i < 0:
        raise PatchError(f"_Cfunc_{symbol}: no pointer load found")
    slot = _rip_target(code, start, i, 7, 3)
    sec = macho.section_of(slot)
    if sec is None or sec.segment != "__DATA":
        raise PatchError(f"_Cfunc_{symbol}: pointer slot {slot:#x} is not in __DATA")
    target = macho.u64(slot)
    if not macho.in_text(target):
        raise PatchError(f"_Cfunc_{symbol}: slot does not point into __text")
    return {"slot": slot, "target": target}


def _sign_mode_global(macho: MachO, funcs: GoFuncs) -> int:
    """`updateStartEnabled` compares the sign mode with 1 (export) and 3 (Apple ID)."""
    start, end = funcs.get("sideloadly/gui.updateStartEnabled")
    code = macho.read(start, end - start)
    found = {}
    for imm in (1, 3):
        targets = set()
        for i in _find_all(code, bytes.fromhex("48833d")):
            if i + 8 <= len(code) and code[i + 7] == imm:
                targets.add(_rip_target(code, start, i, 8, 3))
        found[imm] = targets
    common = found[1] & found[3]
    if len(common) != 1:
        raise PatchError(f"sign-mode global not identified uniquely: {found}")
    return common.pop()


def _calls(code: bytes, base: int) -> List[Tuple[int, int]]:
    out = []
    for i in _find_all(code, b"\xe8"):
        if i + 5 <= len(code):
            out.append((i, _rip_target(code, base, i, 5, 1)))
    return out


def _callback_globals(macho: MachO, register_wrapper: int) -> Dict[str, Dict[str, int]]:
    """
    registerRun's C wrapper calls a helper that does:
        reg_progress(cb1); reg_rest(cb2, cb3, cb4)
    where each reg_* just stores its arguments into engine globals.
    """
    wrapper = macho.read(register_wrapper, 0x20)
    inner_calls = [t for _i, t in _calls(wrapper, register_wrapper) if macho.in_text(t)]
    if not inner_calls:
        raise PatchError("registerRun wrapper: helper call not found")
    inner = inner_calls[0]
    body = macho.read(inner, 0x35)
    if body[-1:] != b"\xc3" and b"\xc3" not in body:
        raise PatchError("registerRun helper: unexpected size")
    body = body[: body.index(b"\x5d\xc3") + 2]
    leas = []
    for prefix in (b"\x48\x8d\x05", b"\x48\x8d\x0d", b"\x48\x8d\x15"):
        leas += [(i, _rip_target(body, inner, i, 7, 3)) for i in _find_all(body, prefix)]
    trampolines = [t for _i, t in sorted(leas)]
    registrars = [t for _i, t in _calls(body, inner) if macho.in_text(t)]
    if len(trampolines) != 4 or len(registrars) != 2:
        raise PatchError("registerRun helper: expected 4 callbacks and 2 registrars")

    def stores(fn: int, modrm: bytes) -> int:
        code = macho.read(fn, 0x24)
        code = code[: code.index(b"\x5d\xc3") + 2]
        i = code.find(b"\x48\x89" + modrm)
        if i < 0:
            raise PatchError("callback registrar: store not found")
        return _rip_target(code, fn, i, 7, 3)

    first, rest = registrars
    return {
        "progress": {"slot": stores(first, b"\x3d"), "target": trampolines[0]},
        "ask": {"slot": stores(rest, b"\x3d"), "target": trampolines[1]},
        "dismiss": {"slot": stores(rest, b"\x35"), "target": trampolines[2]},
        "anisette": {"slot": stores(rest, b"\x15"), "target": trampolines[3]},
    }


def _engine_entry(macho: MachO, dispatch_wrapper: int) -> Dict[str, int]:
    """
    The `dispatch` cgo wrapper is `top0 = _cgo_topofstack(); r = engine(...);
    top1 = _cgo_topofstack()`: the Go stack may move while the engine calls back
    into Go, so a replacement hook has to repeat that adjustment.
    """
    code = macho.read(dispatch_wrapper, 0x90)
    code = code[: code.index(b"\x5d\xc3") + 2]
    targets = [t for _i, t in _calls(code, dispatch_wrapper) if macho.in_text(t)]
    if len(targets) != 3 or targets[0] != targets[2] or targets[0] == targets[1]:
        raise PatchError(f"dispatch wrapper: unexpected call pattern {[hex(t) for t in targets]}")
    return {"topofstack": targets[0], "engine": targets[1]}


def engine_offsets(macho: MachO, funcs: GoFuncs) -> Dict[str, object]:
    slots = {
        name: _cgo_slot(macho, funcs, name)
        for name in ("dispatch", "dispatchRun", "disposeof", "registerRun", "replyTo", "stopRun")
    }
    return {
        **_engine_entry(macho, slots["dispatch"]["target"]),
        "slots": slots,
        "callbacks": _callback_globals(macho, slots["registerRun"]["target"]),
        "sign_mode": _sign_mode_global(macho, funcs),
        "anchor": funcs.get("sideloadly/gui.updateStartEnabled")[0],
    }
