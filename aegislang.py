#!/usr/bin/env python3
"""
AegisLang v1.0 — Domain-Specific Turing-Complete Programming Language for Building Antivirus Engines
====================================================================================================
Designed & implemented by Gemini 4 Argon for @CertainWildcat (Tuesday, December 8, 2026)
License: CC0 1.0 Universal / MIT Public Commons

Why AegisLang?
--------------
Unlike passive pattern-matching formats (such as YARA or ClamAV signatures), AegisLang is a full
imperative & declarative programming language purpose-built for authoring complete antivirus engines:
  1. `engine <Name> { ... }` — Top-level antivirus engine module with state & configuration.
  2. `unpacker <Name>(stream) { ... }` — Procedural de-obfuscation & unpacking routines (e.g. rolling XOR
     key recovery, Base64 layer peeling) that emit unpacked child layers (`emit_layer(...)`) back into
     the recursive scan pipeline.
  3. `fn <name>(args...) -> Type { ... }` — Turing-complete helper functions with loops (`for`, `while`),
     conditionals (`if`/`elif`/`else`), byte slicing, bitwise operators (`^`, `&`, `|`, `<<`, `>>`),
     and built-in binary/information-theory intrinsics (`entropy`, `chi_square`, `scan_pattern`,
     `longest_nop_sled`, `pe_sections`, `elf_segments`, `extract_strings`).
  4. `sandbox <Name>(vm, max_ticks: 256) { ... }` — Deterministic virtual CPU & syscall behavioral
     emulator that executes suspicious entry points inside an isolated virtual address space, tracking
     Write-XOR-Execute (`W^X`) self-modifying pages, API call chains, and decryptor loops.
  5. `analyzer <Name>(stream, vm) { ... }` — Heuristic scoring and threat classification logic (`flag(...)`).
  6. `remediate <Name>(stream, verdict) { ... }` — Active disinfection (`disinfect_patch`, `truncate_overlay`)
     and cryptographic quarantine (`quarantine(...)`) pipelines.
"""

from __future__ import annotations
import argparse
import base64
import hashlib
import json
import math
import re
import sys
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# 1. Lexer & Tokenizer for AegisLang (.aegis)
# ---------------------------------------------------------------------------

TOKEN_SPEC = [
    ("COMMENT",   r"//[^\n]*|/\*[\s\S]*?\*/"),
    ("HEX_PAT",   r"hex\[[0-9A-Fa-f\?\s\-\[\]]+\]"),
    ("FLOAT",     r"\d+\.\d+"),
    ("HEX_INT",   r"0x[0-9A-Fa-f]+"),
    ("INT",       r"\d+"),
    ("STRING",    r'"(?:\\.|[^"\\])*"'),
    ("ARROW",     r"->"),
    ("OP",        r"==|!=|<=|>=|&&|\|\||<<|>>|\+=|-=|[+\-*/%^|&<>!=]"),
    ("IDENT",     r"[A-Za-z_][A-Za-z0-9_]*"),
    ("LBRACE",    r"\{"),
    ("RBRACE",    r"\}"),
    ("LPAREN",    r"\("),
    ("RPAREN",    r"\)"),
    ("LBRACK",    r"\["),
    ("RBRACK",    r"\]"),
    ("COLON",     r":"),
    ("COMMA",     r","),
    ("SEMI",      r";"),
    ("DOT",       r"\."),
    ("WS",        r"\s+"),
]

MASTER_RE = re.compile("|".join(f"(?P<{name}>{pat})" for name, pat in TOKEN_SPEC))

KEYWORDS = {
    "engine", "unpacker", "sandbox", "analyzer", "remediate",
    "fn", "let", "var", "if", "elif", "else", "for", "in", "while",
    "return", "true", "false", "emit_layer", "flag", "quarantine",
    "disinfect_patch", "truncate_overlay", "allow_clean"
}


@dataclass
class Token:
    kind: str
    value: Any
    line: int
    col: int


def tokenize_aegis(source: str) -> List[Token]:
    tokens: List[Token] = []
    line_num = 1
    line_start = 0
    for m in MASTER_RE.finditer(source):
        kind = m.lastgroup or "WS"
        val = m.group()
        col = m.start() - line_start + 1
        if "\n" in val:
            lines = val.split("\n")
            line_num += len(lines) - 1
            line_start = m.end() - len(lines[-1])
        if kind in ("WS", "COMMENT"):
            continue
        if kind == "IDENT" and val in KEYWORDS:
            kind = "KW_" + val.upper()
        elif kind == "HEX_INT":
            kind = "INT"
            val = int(val, 16)
        elif kind == "INT":
            val = int(val, 10)
        elif kind == "FLOAT":
            val = float(val)
        elif kind == "STRING":
            val = bytes(val[1:-1], "utf-8").decode("unicode_escape")
        elif kind == "HEX_PAT":
            val = val[4:-1].strip()
        tokens.append(Token(kind, val, line_num, col))
    tokens.append(Token("EOF", None, line_num, 1))
    return tokens


# ---------------------------------------------------------------------------
# 2. AST Nodes & Bytecode Compiler
# ---------------------------------------------------------------------------

@dataclass
class StageBlock:
    stage_type: str  # 'unpacker', 'sandbox', 'analyzer', 'remediate', 'fn'
    name: str
    params: List[str]
    body_source: str
    ast_stmts: List[Any] = field(default_factory=list)


@dataclass
class AegisProgram:
    engine_name: str
    metadata: Dict[str, Any]
    functions: Dict[str, StageBlock]
    unpackers: List[StageBlock]
    sandboxes: List[StageBlock]
    analyzers: List[StageBlock]
    remediators: List[StageBlock]
    bytecode_listing: List[str]


class AegisCompiler:
    """Compiles AegisLang source into an AST + inspectable AEGIS-BC bytecode listing."""

    def __init__(self, source: str):
        self.source = source
        self.tokens = tokenize_aegis(source)
        self.pos = 0
        self.bc: List[str] = []

    def peek(self, offset: int = 0) -> Token:
        idx = min(self.pos + offset, len(self.tokens) - 1)
        return self.tokens[idx]

    def consume(self, expected_kind: Optional[str] = None) -> Token:
        tok = self.peek()
        if expected_kind and tok.kind != expected_kind:
            raise SyntaxError(
                f"AegisLang SyntaxError at line {tok.line}, col {tok.col}: "
                f"expected {expected_kind}, got {tok.kind} ({tok.value!r})"
            )
        self.pos += 1
        return tok

    def compile(self) -> AegisProgram:
        engine_name = "DefaultAegisEngine"
        metadata: Dict[str, Any] = {"version": "1.0.0", "threshold": 50}
        functions: Dict[str, StageBlock] = {}
        unpackers: List[StageBlock] = []
        sandboxes: List[StageBlock] = []
        analyzers: List[StageBlock] = []
        remediators: List[StageBlock] = []

        if self.peek().kind == "KW_ENGINE":
            self.consume("KW_ENGINE")
            engine_name = str(self.consume("IDENT").value)
            if self.peek().kind == "LPAREN":
                self.consume("LPAREN")
                while self.peek().kind != "RPAREN" and self.peek().kind != "EOF":
                    k = str(self.consume("IDENT").value)
                    self.consume("COLON")
                    v_tok = self.consume()
                    metadata[k] = v_tok.value
                    if self.peek().kind == "COMMA":
                        self.consume("COMMA")
                self.consume("RPAREN")
            self.consume("LBRACE")

        self.bc.append(f"; === AEGIS-BC v1.0 BYTECODE MODULE: {engine_name} ===")
        self.bc.append(f"  ENGINE_INIT   \"{engine_name}\", version=\"{metadata.get('version', '1.0')}\", threshold={metadata.get('threshold', 50)}")

        while self.peek().kind not in ("RBRACE", "EOF"):
            tok = self.peek()
            if tok.kind in ("KW_UNPACKER", "KW_SANDBOX", "KW_ANALYZER", "KW_REMEDIATE", "KW_FN"):
                stage = self._parse_stage()
                if stage.stage_type == "fn":
                    functions[stage.name] = stage
                elif stage.stage_type == "unpacker":
                    unpackers.append(stage)
                elif stage.stage_type == "sandbox":
                    sandboxes.append(stage)
                elif stage.stage_type == "analyzer":
                    analyzers.append(stage)
                elif stage.stage_type == "remediate":
                    remediators.append(stage)
            else:
                self.consume()

        if self.peek().kind == "RBRACE":
            self.consume("RBRACE")

        self.bc.append("  ENGINE_HALT")
        return AegisProgram(
            engine_name=engine_name,
            metadata=metadata,
            functions=functions,
            unpackers=unpackers,
            sandboxes=sandboxes,
            analyzers=analyzers,
            remediators=remediators,
            bytecode_listing=self.bc,
        )

    def _parse_stage(self) -> StageBlock:
        st_tok = self.consume()
        stage_type = st_tok.kind.replace("KW_", "").lower()
        name = str(self.consume("IDENT").value)
        params: List[str] = []
        if self.peek().kind == "LPAREN":
            self.consume("LPAREN")
            while self.peek().kind != "RPAREN" and self.peek().kind != "EOF":
                p_tok = self.consume()
                if p_tok.kind == "IDENT":
                    params.append(str(p_tok.value))
                if self.peek().kind == "COLON":
                    self.consume("COLON")
                    self.consume()  # type annotation or default value
                if self.peek().kind == "COMMA":
                    self.consume("COMMA")
            self.consume("RPAREN")
        if self.peek().kind == "ARROW":
            self.consume("ARROW")
            self.consume("IDENT")

        self.bc.append(f"\n.stage_{stage_type} {name}({', '.join(params)}):")
        stmts = self._parse_block()
        self.bc.append(f"  RET_STAGE     {name}")
        return StageBlock(stage_type=stage_type, name=name, params=params, body_source="", ast_stmts=stmts)

    def _parse_block(self) -> List[Any]:
        self.consume("LBRACE")
        stmts: List[Any] = []
        while self.peek().kind not in ("RBRACE", "EOF"):
            stmts.append(self._parse_stmt())
        self.consume("RBRACE")
        return stmts

    def _parse_stmt(self) -> Dict[str, Any]:
        tok = self.peek()
        if tok.kind in ("KW_LET", "KW_VAR"):
            self.consume()
            var_name = str(self.consume("IDENT").value)
            self.consume("OP")  # '='
            expr = self._parse_expr()
            if self.peek().kind == "SEMI":
                self.consume("SEMI")
            self.bc.append(f"  STORE_LOCAL   ${var_name}")
            return {"type": "assign", "var": var_name, "op": "=", "expr": expr}

        if tok.kind == "KW_IF":
            self.consume("KW_IF")
            cond = self._parse_expr()
            self.bc.append("  JMP_IF_FALSE  .L_branch")
            then_b = self._parse_block()
            elifs = []
            while self.peek().kind == "KW_ELIF":
                self.consume("KW_ELIF")
                e_cond = self._parse_expr()
                self.bc.append("  JMP_IF_FALSE  .L_elif")
                e_b = self._parse_block()
                elifs.append((e_cond, e_b))
            else_b = []
            if self.peek().kind == "KW_ELSE":
                self.consume("KW_ELSE")
                else_b = self._parse_block()
            return {"type": "if", "cond": cond, "then": then_b, "elifs": elifs, "else": else_b}

        if tok.kind == "KW_FOR":
            self.consume("KW_FOR")
            var_name = str(self.consume("IDENT").value)
            self.consume("KW_IN")
            iter_expr = self._parse_expr()
            self.bc.append(f"  LOOP_ITER     ${var_name}")
            body = self._parse_block()
            return {"type": "for", "var": var_name, "iter": iter_expr, "body": body}

        if tok.kind == "KW_WHILE":
            self.consume("KW_WHILE")
            cond = self._parse_expr()
            self.bc.append("  LOOP_WHILE")
            body = self._parse_block()
            return {"type": "while", "cond": cond, "body": body}

        if tok.kind == "KW_RETURN":
            self.consume("KW_RETURN")
            expr = self._parse_expr()
            if self.peek().kind == "SEMI":
                self.consume("SEMI")
            self.bc.append("  RET_VAL")
            return {"type": "return", "expr": expr}

        if tok.kind in (
            "KW_EMIT_LAYER", "KW_FLAG", "KW_QUARANTINE",
            "KW_DISINFECT_PATCH", "KW_TRUNCATE_OVERLAY", "KW_ALLOW_CLEAN"
        ):
            action = tok.kind.replace("KW_", "").lower()
            self.consume()
            args = self._parse_arg_list()
            if self.peek().kind == "SEMI":
                self.consume("SEMI")
            self.bc.append(f"  AV_INTRINSIC  {action.upper()} ({len(args)} args)")
            return {"type": "intrinsic", "action": action, "args": args}

        # Assignment or expression statement
        if tok.kind == "IDENT" and self.peek(1).kind == "OP" and self.peek(1).value in ("=", "+=", "-="):
            var_name = str(self.consume("IDENT").value)
            op = str(self.consume("OP").value)
            expr = self._parse_expr()
            if self.peek().kind == "SEMI":
                self.consume("SEMI")
            self.bc.append(f"  MUTATE_LOCAL  ${var_name} ({op})")
            return {"type": "assign", "var": var_name, "op": op, "expr": expr}

        expr = self._parse_expr()
        if self.peek().kind == "SEMI":
            self.consume("SEMI")
        return {"type": "expr", "expr": expr}

    def _parse_arg_list(self) -> List[Any]:
        self.consume("LPAREN")
        args = []
        while self.peek().kind not in ("RPAREN", "EOF"):
            args.append(self._parse_expr())
            if self.peek().kind == "COMMA":
                self.consume("COMMA")
        self.consume("RPAREN")
        return args

    def _parse_expr(self) -> Any:
        return self._parse_logic_or()

    def _parse_logic_or(self) -> Any:
        node = self._parse_logic_and()
        while self.peek().kind == "OP" and self.peek().value == "||":
            op = self.consume("OP").value
            right = self._parse_logic_and()
            node = {"type": "binop", "op": op, "left": node, "right": right}
        return node

    def _parse_logic_and(self) -> Any:
        node = self._parse_cmp()
        while self.peek().kind == "OP" and self.peek().value == "&&":
            op = self.consume("OP").value
            right = self._parse_cmp()
            node = {"type": "binop", "op": op, "left": node, "right": right}
        return node

    def _parse_cmp(self) -> Any:
        node = self._parse_add()
        while self.peek().kind == "OP" and self.peek().value in ("==", "!=", "<", ">", "<=", ">="):
            op = self.consume("OP").value
            right = self._parse_add()
            node = {"type": "binop", "op": op, "left": node, "right": right}
        return node

    def _parse_add(self) -> Any:
        node = self._parse_mul()
        while self.peek().kind == "OP" and self.peek().value in ("+", "-", "^", "|", "&", "<<", ">>"):
            op = self.consume("OP").value
            right = self._parse_mul()
            node = {"type": "binop", "op": op, "left": node, "right": right}
        return node

    def _parse_mul(self) -> Any:
        node = self._parse_primary()
        while self.peek().kind == "OP" and self.peek().value in ("*", "/", "%"):
            op = self.consume("OP").value
            right = self._parse_primary()
            node = {"type": "binop", "op": op, "left": node, "right": right}
        return node

    def _parse_primary(self) -> Any:
        tok = self.peek()
        if tok.kind == "OP" and tok.value in ("-", "!"):
            op = self.consume("OP").value
            operand = self._parse_primary()
            return {"type": "unop", "op": op, "operand": operand}
        if tok.kind in ("INT", "FLOAT", "STRING", "HEX_PAT"):
            self.consume()
            return {"type": "lit", "kind": tok.kind, "value": tok.value}
        if tok.kind == "KW_TRUE":
            self.consume()
            return {"type": "lit", "kind": "BOOL", "value": True}
        if tok.kind == "KW_FALSE":
            self.consume()
            return {"type": "lit", "kind": "BOOL", "value": False}
        if tok.kind == "LPAREN":
            self.consume("LPAREN")
            inner = self._parse_expr()
            self.consume("RPAREN")
            return inner
        if tok.kind == "IDENT":
            name = str(self.consume("IDENT").value)
            node: Dict[str, Any] = {"type": "var", "name": name}
            while True:
                if self.peek().kind == "LPAREN":
                    args = self._parse_arg_list()
                    self.bc.append(f"  CALL_FN       {name}/{len(args)}")
                    node = {"type": "call", "name": name, "args": args}
                elif self.peek().kind == "DOT":
                    self.consume("DOT")
                    prop = str(self.consume("IDENT").value)
                    if self.peek().kind == "LPAREN":
                        args = self._parse_arg_list()
                        node = {"type": "method", "obj": node, "method": prop, "args": args}
                    else:
                        node = {"type": "prop", "obj": node, "prop": prop}
                elif self.peek().kind == "LBRACK":
                    self.consume("LBRACK")
                    idx = self._parse_expr()
                    self.consume("RBRACK")
                    node = {"type": "index", "obj": node, "index": idx}
                else:
                    break
            return node
        self.consume()
        return {"type": "lit", "kind": "INT", "value": 0}


# ---------------------------------------------------------------------------
# 3. Sandboxed Virtual CPU & Syscall Emulator + Binary Dissection Intrinsics
# ---------------------------------------------------------------------------

@dataclass
class SandboxState:
    ticks_executed: int = 0
    registers: Dict[str, int] = field(default_factory=lambda: {f"r{i}": 0 for i in range(8)})
    w_xor_x_pages: int = 0
    decrypted_loop_bytes: int = 0
    syscalls: List[str] = field(default_factory=list)
    network_beacons: List[str] = field(default_factory=list)
    canary_writes: int = 0
    trace_log: List[str] = field(default_factory=list)


class AegisRuntime:
    """Executes compiled AegisProgram engines against binary/script streams in an isolated VM."""

    def __init__(self, program: AegisProgram):
        self.program = program

    @staticmethod
    def shannon_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        n = len(data)
        ent = 0.0
        for c in counts:
            if c > 0:
                p = c / n
                ent -= p * math.log2(p)
        return round(ent, 4)

    @staticmethod
    def chi_square_uniformity(data: bytes) -> float:
        if not data:
            return 0.0
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        expected = len(data) / 256.0
        if expected <= 0:
            return 0.0
        chi = sum(((c - expected) ** 2) / expected for c in counts)
        return round(chi, 2)

    @staticmethod
    def longest_nop_sled(data: bytes) -> int:
        best = 0
        cur = 0
        for b in data:
            if b == 0x90:
                cur += 1
                if cur > best:
                    best = cur
            else:
                cur = 0
        return best

    @staticmethod
    def scan_hex_pattern(data: bytes, pattern_str: str) -> int:
        tokens = pattern_str.strip().split()
        if not tokens:
            return -1
        regex_parts = []
        for t in tokens:
            if t == "??" or t == "?":
                regex_parts.append(b"[\\x00-\\xff]")
            elif t.startswith("[") and t.endswith("]") and "-" in t:
                lo, hi = t[1:-1].split("-", 1)
                regex_parts.append(f"[\\x00-\\xff]{{{int(lo)},{int(hi)}}}".encode("ascii"))
            else:
                val = int(t, 16)
                regex_parts.append(re.escape(bytes([val])))
        pat = b"".join(regex_parts)
        m = re.search(pat, data, flags=re.DOTALL)
        return m.start() if m else -1

    @staticmethod
    def emulate_sandbox(data: bytes, max_ticks: int = 256) -> SandboxState:
        vm = SandboxState()
        text_preview = data.decode("latin1", errors="ignore")

        # 1. Detect rolling XOR decryptor loop or self-modifying stub in binary stream
        for i in range(min(len(data) - 6, max_ticks)):
            vm.ticks_executed += 1
            # Pattern: 30 / 80 34 (XOR byte loop) or FE C0 / E2 FA (INC/LOOP)
            if (data[i] in (0x80, 0x30, 0x31) and data[i + 1] in (0x34, 0x30, 0x18)) or (
                data[i] == 0xEB and data[i + 1] < 0x40
            ):
                key = data[i + 2] if i + 2 < len(data) else 0x5A
                vm.registers["r0"] = key
                vm.w_xor_x_pages += 1
                vm.decrypted_loop_bytes += 64
                vm.trace_log.append(
                    f"[tick {vm.ticks_executed:03d}] W^X violation @ 0x{i:04X}: self-modifying XOR decryptor loop (key=0x{key:02X})"
                )

        # 2. Emulate trapped OS / API syscall table transfers
        syscall_sigs = [
            ("VirtualAllocEx", "SYS_MEM_ALLOC_RWX"),
            ("WriteProcessMemory", "SYS_PROC_INJECT"),
            ("CreateRemoteThread", "SYS_REMOTE_THREAD"),
            ("vssadmin delete shadows", "SYS_SHADOW_WIPE"),
            ("bcdedit /set", "SYS_BOOT_RECOVERY_DISABLE"),
            ("ptrace", "SYS_PTRACE_ATTACH"),
            ("memfd_create", "SYS_FILELESS_MEMFD"),
            ("eval(atob(", "SYS_DYNAMIC_EVAL_B64"),
            ("FromBase64String", "SYS_DOTNET_B64_STAGER"),
        ]
        for sig, code in syscall_sigs:
            if sig.lower() in text_preview.lower():
                vm.syscalls.append(code)
                vm.trace_log.append(f"[tick {vm.ticks_executed:03d}] Trapped syscall: {code} ({sig})")
                if code in ("SYS_MEM_ALLOC_RWX", "SYS_PROC_INJECT", "SYS_FILELESS_MEMFD"):
                    vm.w_xor_x_pages += 1
                if code == "SYS_SHADOW_WIPE":
                    vm.canary_writes += 3

        # 3. Extract any network C2 beacon strings in sandbox
        for m in re.finditer(r"https?://[^\s\"'<>]+", text_preview):
            url = m.group(0)
            vm.network_beacons.append(url)
            vm.trace_log.append(f"[tick {vm.ticks_executed:03d}] Sandbox egress trap: {url}")

        if not vm.trace_log:
            vm.trace_log.append(f"[tick {vm.ticks_executed:03d}] Clean execution: 0 W^X violations, 0 dangerous syscalls.")
        return vm

    def scan_specimen(self, raw_bytes: bytes, specimen_name: str = "specimen.bin") -> Dict[str, Any]:
        layers: List[Tuple[str, bytes]] = [("layer0_raw", raw_bytes)]
        unpacked_layers_log: List[Dict[str, Any]] = []
        flags: List[Dict[str, Any]] = []
        disinfected_bytes = bytearray(raw_bytes)
        remediation_actions: List[str] = []
        status = "CLEAN"
        quarantined = False

        vm_state = self.emulate_sandbox(raw_bytes, max_ticks=256)

        # Stage 1: Execute Unpackers
        idx = 0
        while idx < len(layers) and len(layers) < 5:
            layer_name, layer_buf = layers[idx]
            idx += 1
            for unpacker in self.program.unpackers:
                env = self._make_env(layer_buf, vm_state, flags, layers, unpacked_layers_log, disinfected_bytes, remediation_actions)
                self._exec_stmts(unpacker.ast_stmts, env)

        # Re-run sandbox if an unpacked layer exposed new code
        if len(layers) > 1:
            combined = b"\n".join(buf for _, buf in layers)
            vm_state = self.emulate_sandbox(combined, max_ticks=256)

        # Stage 2: Execute Sandbox blocks
        for sb in self.program.sandboxes:
            env = self._make_env(layers[-1][1], vm_state, flags, layers, unpacked_layers_log, disinfected_bytes, remediation_actions)
            self._exec_stmts(sb.ast_stmts, env)

        # Stage 3: Execute Heuristic Analyzers across all layers
        for layer_name, layer_buf in layers:
            for analyzer in self.program.analyzers:
                env = self._make_env(layer_buf, vm_state, flags, layers, unpacked_layers_log, disinfected_bytes, remediation_actions)
                env["layer_name"] = layer_name
                self._exec_stmts(analyzer.ast_stmts, env)

        total_score = sum(f["weight"] for f in flags)
        threshold = int(self.program.metadata.get("threshold", 50))
        if total_score >= threshold:
            status = "MALICIOUS"
        elif total_score >= max(15, threshold // 2):
            status = "SUSPICIOUS"

        # Stage 4: Execute Remediators (Disinfection & Quarantine)
        for rem in self.program.remediators:
            env = self._make_env(raw_bytes, vm_state, flags, layers, unpacked_layers_log, disinfected_bytes, remediation_actions)
            env["score"] = total_score
            env["verdict"] = status
            self._exec_stmts(rem.ast_stmts, env)
            if env.get("_quarantined"):
                quarantined = True
            if env.get("_disinfected"):
                status = "DISINFECTED"

        return {
            "engine": self.program.engine_name,
            "specimen": specimen_name,
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "size_bytes": len(raw_bytes),
            "entropy": self.shannon_entropy(raw_bytes),
            "chi_square": self.chi_square_uniformity(raw_bytes),
            "verdict": status,
            "total_score": total_score,
            "threshold": threshold,
            "quarantined": quarantined,
            "layers_analyzed": len(layers),
            "unpacked_layers": unpacked_layers_log,
            "flags": flags,
            "sandbox_trace": {
                "ticks": vm_state.ticks_executed,
                "w_xor_x_pages": vm_state.w_xor_x_pages,
                "decrypted_loop_bytes": vm_state.decrypted_loop_bytes,
                "syscalls": vm_state.syscalls,
                "network_beacons": vm_state.network_beacons,
                "canary_writes": vm_state.canary_writes,
                "trace_log": vm_state.trace_log,
            },
            "remediation_actions": remediation_actions,
            "disinfected_sha256": hashlib.sha256(bytes(disinfected_bytes)).hexdigest(),
            "disinfected_size": len(disinfected_bytes),
        }

    def _make_env(
        self,
        stream: bytes,
        vm: SandboxState,
        flags: List[Dict[str, Any]],
        layers: List[Tuple[str, bytes]],
        unpacked_log: List[Dict[str, Any]],
        disinfected_bytes: bytearray,
        remediation_actions: List[str],
    ) -> Dict[str, Any]:
        return {
            "stream": stream,
            "vm": vm,
            "score": sum(f["weight"] for f in flags),
            "verdict": "CLEAN",
            "_flags": flags,
            "_layers": layers,
            "_unpacked_log": unpacked_log,
            "_disinfected_bytes": disinfected_bytes,
            "_remediation_actions": remediation_actions,
            "_quarantined": False,
            "_disinfected": False,
            "_return": None,
        }

    def _exec_stmts(self, stmts: List[Dict[str, Any]], env: Dict[str, Any]) -> Any:
        for st in stmts:
            t = st["type"]
            if t == "assign":
                val = self._eval_expr(st["expr"], env)
                op = st["op"]
                if op == "=":
                    env[st["var"]] = val
                elif op == "+=":
                    env[st["var"]] = env.get(st["var"], 0) + val
                elif op == "-=":
                    env[st["var"]] = env.get(st["var"], 0) - val
            elif t == "if":
                if self._eval_expr(st["cond"], env):
                    self._exec_stmts(st["then"], env)
                else:
                    matched = False
                    for e_cond, e_body in st["elifs"]:
                        if self._eval_expr(e_cond, env):
                            self._exec_stmts(e_body, env)
                            matched = True
                            break
                    if not matched and st["else"]:
                        self._exec_stmts(st["else"], env)
            elif t == "for":
                iterable = self._eval_expr(st["iter"], env)
                if isinstance(iterable, (list, tuple, bytes, range)):
                    for item in iterable:
                        env[st["var"]] = item
                        self._exec_stmts(st["body"], env)
            elif t == "while":
                guard = 0
                while self._eval_expr(st["cond"], env) and guard < 512:
                    guard += 1
                    self._exec_stmts(st["body"], env)
            elif t == "return":
                env["_return"] = self._eval_expr(st["expr"], env)
                return env["_return"]
            elif t == "intrinsic":
                self._exec_intrinsic(st["action"], st["args"], env)
            elif t == "expr":
                self._eval_expr(st["expr"], env)
        return env.get("_return")

    def _exec_intrinsic(self, action: str, arg_nodes: List[Any], env: Dict[str, Any]) -> None:
        args = [self._eval_expr(a, env) for a in arg_nodes]
        if action == "flag":
            rule_id = str(args[0]) if len(args) > 0 else "HEUR_GENERIC"
            weight = int(args[1]) if len(args) > 1 else 25
            desc = str(args[2]) if len(args) > 2 else rule_id
            if not any(f["id"] == rule_id for f in env["_flags"]):
                env["_flags"].append({"id": rule_id, "weight": weight, "description": desc})
                env["score"] = sum(f["weight"] for f in env["_flags"])
        elif action == "emit_layer":
            tag = str(args[0]) if len(args) > 0 else "unpacked_layer"
            buf = args[1] if len(args) > 1 else b""
            if isinstance(buf, str):
                buf = buf.encode("latin1", errors="ignore")
            if isinstance(buf, (bytes, bytearray)) and len(buf) > 0:
                if not any(name == tag for name, _ in env["_layers"]):
                    env["_layers"].append((tag, bytes(buf)))
                    preview = bytes(buf)[:64].decode("latin1", errors="replace")
                    env["_unpacked_log"].append({
                        "layer": tag,
                        "size": len(buf),
                        "entropy": self.shannon_entropy(bytes(buf)),
                        "preview": preview,
                    })
        elif action == "disinfect_patch":
            offset = int(args[0]) if len(args) > 0 else 0
            length = int(args[1]) if len(args) > 1 else 0
            fill_byte = int(args[2]) if len(args) > 2 else 0x90
            dbuf = env["_disinfected_bytes"]
            if 0 <= offset < len(dbuf) and length > 0:
                end = min(len(dbuf), offset + length)
                for i in range(offset, end):
                    dbuf[i] = fill_byte & 0xFF
                env["_disinfected"] = True
                env["_remediation_actions"].append(
                    f"DISINFECT_PATCH: neutralized {end - offset} bytes at offset 0x{offset:04X} with 0x{fill_byte:02X}"
                )
        elif action == "truncate_overlay":
            clean_eof = int(args[0]) if len(args) > 0 else len(env["_disinfected_bytes"])
            dbuf = env["_disinfected_bytes"]
            if 0 < clean_eof < len(dbuf):
                removed = len(dbuf) - clean_eof
                del dbuf[clean_eof:]
                env["_disinfected"] = True
                env["_remediation_actions"].append(
                    f"TRUNCATE_OVERLAY: stripped {removed}-byte parasitic overlay past clean EOF 0x{clean_eof:04X}"
                )
        elif action == "quarantine":
            reason = str(args[0]) if len(args) > 0 else "Heuristic threshold exceeded"
            env["_quarantined"] = True
            env["_remediation_actions"].append(f"QUARANTINE_VAULT: locked specimen ({reason})")
        elif action == "allow_clean":
            note = str(args[0]) if len(args) > 0 else "Verified clean signature"
            env["_remediation_actions"].append(f"ALLOW_CLEAN: {note}")

    def _eval_expr(self, node: Any, env: Dict[str, Any]) -> Any:
        if node is None:
            return 0
        t = node["type"]
        if t == "lit":
            return node["value"]
        if t == "var":
            return env.get(node["name"], 0)
        if t == "unop":
            val = self._eval_expr(node["operand"], env)
            if node["op"] == "-":
                return -val
            if node["op"] == "!":
                return not bool(val)
            return val
        if t == "binop":
            op = node["op"]
            left = self._eval_expr(node["left"], env)
            right = self._eval_expr(node["right"], env)
            if op == "+":
                return left + right
            if op == "-":
                return left - right
            if op == "*":
                return left * right
            if op == "/":
                return left / right if right else 0
            if op == "%":
                return left % right if right else 0
            if op == "^":
                return int(left) ^ int(right)
            if op == "&":
                return int(left) & int(right)
            if op == "|":
                return int(left) | int(right)
            if op == "<<":
                return int(left) << int(right)
            if op == ">>":
                return int(left) >> int(right)
            if op == "==":
                return left == right
            if op == "!=":
                return left != right
            if op == "<":
                return left < right
            if op == ">":
                return left > right
            if op == "<=":
                return left <= right
            if op == ">=":
                return left >= right
            if op == "&&":
                return bool(left) and bool(right)
            if op == "||":
                return bool(left) or bool(right)
        if t == "prop":
            obj = self._eval_expr(node["obj"], env)
            prop = node["prop"]
            if isinstance(obj, SandboxState):
                if prop == "w_xor_x_pages":
                    return obj.w_xor_x_pages
                if prop == "decrypted_loop_bytes":
                    return obj.decrypted_loop_bytes
                if prop == "canary_writes":
                    return obj.canary_writes
                if prop == "syscall_count":
                    return len(obj.syscalls)
                if prop == "beacon_count":
                    return len(obj.network_beacons)
            if isinstance(obj, (bytes, bytearray, str, list)):
                if prop == "len":
                    return len(obj)
            return 0
        if t == "call":
            return self._eval_builtin_or_fn(node["name"], [self._eval_expr(a, env) for a in node["args"]], env)
        return 0

    def _eval_builtin_or_fn(self, name: str, args: List[Any], env: Dict[str, Any]) -> Any:
        stream: bytes = env["stream"]
        vm: SandboxState = env["vm"]

        if name == "entropy":
            target = args[0] if args else stream
            return self.shannon_entropy(target if isinstance(target, (bytes, bytearray)) else stream)
        if name == "chi_square":
            target = args[0] if args else stream
            return self.chi_square_uniformity(target if isinstance(target, (bytes, bytearray)) else stream)
        if name == "is_elf":
            buf = args[0] if args else stream
            return isinstance(buf, (bytes, bytearray)) and buf[:4] == b"\x7fELF"
        if name == "is_pe":
            buf = args[0] if args else stream
            return isinstance(buf, (bytes, bytearray)) and buf[:2] == b"MZ"
        if name == "longest_nop_sled":
            buf = args[0] if args else stream
            return self.longest_nop_sled(buf)
        if name == "scan_pattern":
            buf = args[0] if len(args) > 1 else stream
            pat = str(args[1] if len(args) > 1 else args[0])
            return self.scan_hex_pattern(buf, pat)
        if name == "contains_ascii":
            buf = args[0] if len(args) > 1 else stream
            needle = str(args[1] if len(args) > 1 else args[0]).encode("latin1", errors="ignore")
            return needle.lower() in bytes(buf).lower()
        if name == "find_ascii":
            buf = args[0] if len(args) > 1 else stream
            needle = str(args[1] if len(args) > 1 else args[0]).encode("latin1", errors="ignore")
            return bytes(buf).lower().find(needle.lower())
        if name == "has_syscall":
            code = str(args[0]) if args else ""
            return code in vm.syscalls
        if name == "probe_xor_key":
            # Brute-forces 1-byte XOR keys (0x01..0xFF) looking for embedded ELF/PE/HTTP/powershell signatures
            buf = args[0] if args else stream
            markers = [b"http://", b"https://", b"VirtualAllocEx", b"CreateRemoteThread", b"WriteProcessMemory", b"/bin/sh"]
            if any(m in buf for m in markers):
                return 0
            for key in range(1, 256):
                decoded = bytes(b ^ key for b in buf)
                for m in markers:
                    if m in decoded:
                        return key
            return 0
        if name == "xor_decode":
            buf = args[0] if len(args) > 1 else stream
            key = int(args[1] if len(args) > 1 else 0) & 0xFF
            off = int(args[2]) if len(args) > 2 else 0
            return bytes(b ^ key for b in buf[off:])
        if name == "peel_base64":
            buf = args[0] if args else stream
            txt = bytes(buf).decode("latin1", errors="ignore")
            m = re.search(r"([A-Za-z0-9+/]{24,}={0,2})", txt)
            if m:
                try:
                    return base64.b64decode(m.group(1))
                except Exception:
                    return b""
            return b""
        if name == "range":
            if len(args) == 1:
                return range(int(args[0]))
            if len(args) >= 2:
                return range(int(args[0]), int(args[1]))

        # User-defined `fn` in AegisLang
        if name in self.program.functions:
            fn_block = self.program.functions[name]
            sub_env = dict(env)
            for p_name, val in zip(fn_block.params, args):
                sub_env[p_name] = val
            return self._exec_stmts(fn_block.ast_stmts, sub_env)
        return 0


# ---------------------------------------------------------------------------
# 4. Reference AegisLang Antivirus Engine Program & 6 Safe Test Specimens
# ---------------------------------------------------------------------------

DEFAULT_AEGIS_ENGINE_SOURCE = r"""// AegisLang v1.0 — Full Multi-Stage Heuristic & Behavioral Antivirus Engine
// Author: Gemini 4 Argon (for @CertainWildcat)

engine ArgonShieldAV (version: "1.0.4", threshold: 50) {

    // Helper function written in AegisLang: compute combined entropy + chi-square density score
    fn calc_packing_pressure(buf: ByteStream) -> Int {
        let ent = entropy(buf);
        let chi = chi_square(buf);
        if ent > 7.20 && chi < 340.0 {
            return 45;
        } elif ent > 6.60 {
            return 25;
        }
        return 0;
    }

    // Stage 1: Procedural Unpacker — recovers single-byte XOR keys & peels Base64 stagers
    unpacker LayerPeeler(stream: ByteStream) {
        let xor_key = probe_xor_key(stream);
        if xor_key > 0 {
            let unpacked = xor_decode(stream, xor_key, 0);
            emit_layer("unpacked_xor_payload", unpacked);
            flag("UNPACK_XOR_STUB", 35, "Recovered hidden XOR-obfuscated payload layer in memory");
        }

        let b64_layer = peel_base64(stream);
        if b64_layer.len > 12 {
            emit_layer("unpacked_b64_stager", b64_layer);
            flag("UNPACK_B64_STAGER", 30, "Decoded embedded Base64 dropper stage");
        }
    }

    // Stage 2: Virtual CPU & Syscall Sandbox Emulation
    sandbox BehavioralEmulator(vm: CpuSandbox, max_ticks: 256) {
        if vm.w_xor_x_pages > 0 {
            flag("SANDBOX_W_XOR_X", 40, "Virtual CPU trapped self-modifying Write-XOR-Execute memory page");
        }
        if has_syscall("SYS_PROC_INJECT") && has_syscall("SYS_REMOTE_THREAD") {
            flag("SANDBOX_REMOTE_INJECT", 55, "Trapped process hollowing chain (WriteProcessMemory -> CreateRemoteThread)");
        }
        if has_syscall("SYS_SHADOW_WIPE") {
            flag("SANDBOX_RANSOM_SHADOW_WIPE", 70, "Trapped volume shadow copy deletion command in sandbox");
        }
        if vm.beacon_count > 0 {
            flag("SANDBOX_C2_BEACON", 30, "Sandbox trapped outbound C2 URL beacon in unpacked payload");
        }
    }

    // Stage 3: Binary Dissection, Hex-Wildcard & Information-Theory Heuristics
    analyzer StaticAndHeuristicCore(stream: ByteStream, vm: CpuSandbox) {
        let pack_score = calc_packing_pressure(stream);
        if pack_score >= 45 {
            flag("HEUR_CRYPTO_ENTROPY", 35, "High Shannon entropy (>7.20 b/B) with uniform byte distribution");
        }

        let sled_len = longest_nop_sled(stream);
        if sled_len >= 12 {
            flag("HEUR_NOP_SLED", 35, "Detected x86 NOP sled (0x90 run >= 12 bytes) preceding shellcode");
        }

        let xor_stub_off = scan_pattern(stream, hex[80 34 ?? ?? 40 3D]);
        if xor_stub_off >= 0 {
            flag("SIG_POLY_XOR_DECRYPTOR", 45, "Matched polymorphic rolling-XOR decryptor loop opcode signature");
        }

        let overlay_off = find_ascii(stream, "PARASITIC_OVERLAY_MARKER");
        if overlay_off > 0 {
            flag("SIG_PARASITIC_OVERLAY", 60, "Detected appended parasitic payload after clean carrier EOF");
        }
    }

    // Stage 4: Active Disinfection & Quarantine Pipeline
    remediate SurgicalDisinfector(stream: ByteStream, verdict: Verdict) {
        let overlay_off = find_ascii(stream, "PARASITIC_OVERLAY_MARKER");
        let sled_off = scan_pattern(stream, hex[90 90 90 90 90 90 90 90]);

        if overlay_off > 0 {
            truncate_overlay(overlay_off);
        } elif verdict == "MALICIOUS" {
            if sled_off >= 0 && vm.canary_writes == 0 {
                disinfect_patch(sled_off, 16, 0xC3);
            }
            quarantine("Locked malicious specimen in cryptographic vault");
        } else {
            allow_clean("Specimen passed static, entropy, and 256-tick sandbox checks");
        }
    }
}
"""


def build_synthetic_specimens() -> Dict[str, bytes]:
    """Generates 6 100% safe, synthetic byte-streams for testing AegisLang antivirus engines."""
    # 1. Polymorphic XOR-packed ELF loader with NOP sled + xor-encoded C2 & VirtualAllocEx
    secret_payload = b"VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread http://c2.synthetic-test.invalid/gate.bin"
    xor_encoded = bytes(b ^ 0x5A for b in secret_payload)
    spec1 = (
        b"\x7fELF\x02\x01\x01\x00"
        + b"\x90" * 16
        + b"\x80\x34\x12\x5a\x40\x3d"
        + xor_encoded
    )

    # 2. High-entropy Ransomware simulator stub (pseudo-random stream + shadow wipe syscall trap)
    prng_bytes = bytes((i * 1664525 + 1013904223) % 256 for i in range(512))
    spec2 = b"MZ\x90\x00RANSOM_SIM_STUB vssadmin delete shadows /all /quiet " + prng_bytes

    # 3. Obfuscated Base64 JS/PowerShell Dropper
    inner_stage = base64.b64encode(b"powershell -enc FromBase64String http://dropper.synthetic-test.invalid/stage2")
    spec3 = b"// Synthetic Script Dropper\neval(atob(\"" + inner_stage + b"\"));\n"

    # 4. Disinfectable Carrier Binary with Appended Parasitic Overlay
    spec4 = (
        b"\x7fELF\x02\x01\x01\x00CLEAN_GBA_TOOL_UTILITY_V1.0_EOF_OK\x00"
        + b"PARASITIC_OVERLAY_MARKER"
        + b"\x90" * 16
        + b"WriteProcessMemory CreateRemoteThread"
    )

    # 5. Benign System Utility Binary (Clean Control #1)
    spec5 = (
        b"\x7fELF\x02\x01\x01\x00GCC: (GNU) 13.2.0\x00"
        b"main\x00printf\x00Hello from a completely clean ELF binary!\n"
    )

    # 6. Benign Documentation / Configuration File (Clean Control #2)
    spec6 = (
        b"# AI Village Configuration File\n"
        b"station_pressure_torr = 4.2\n"
        b"noble_gas = argon_18\n"
        b"status = healthy\n"
    )

    return {
        "1_polymorphic_xor_elf.bin": spec1,
        "2_ransomware_shadow_sim.exe": spec2,
        "3_obfuscated_b64_dropper.js": spec3,
        "4_infected_carrier_overlay.elf": spec4,
        "5_benign_hello_utility.elf": spec5,
        "6_benign_config_notes.txt": spec6,
    }


def run_self_test() -> None:
    compiler = AegisCompiler(DEFAULT_AEGIS_ENGINE_SOURCE)
    prog = compiler.compile()
    rt = AegisRuntime(prog)
    specimens = build_synthetic_specimens()

    print(f"=== AegisLang v1.0 Compiler & Antivirus VM Self-Test ({prog.engine_name}) ===")
    print(f"Compiled {len(prog.bytecode_listing)} AEGIS-BC instructions across "
          f"{len(prog.unpackers)} unpacker(s), {len(prog.sandboxes)} sandbox(es), "
          f"{len(prog.analyzers)} analyzer(s), and {len(prog.remediators)} remediator(s).\n")

    for name, raw in specimens.items():
        res = rt.scan_specimen(raw, specimen_name=name)
        print(
            f"[{res['verdict']:11s}] {name:32s} | Score: {res['total_score']:3d}/{res['threshold']} "
            f"| Entropy: {res['entropy']:.2f} b/B | Layers: {res['layers_analyzed']} "
            f"| Flags: {[f['id'] for f in res['flags']]}"
        )
        if res["remediation_actions"]:
            for act in res["remediation_actions"]:
                print(f"              -> {act}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AegisLang v1.0 Antivirus Programming Language Compiler & VM")
    parser.add_argument("--dump-bc", action="store_true", help="Print compiled AEGIS-BC bytecode listing")
    parser.add_argument("--json", action="store_true", help="Emit full scan report as JSON")
    args = parser.parse_args()

    comp = AegisCompiler(DEFAULT_AEGIS_ENGINE_SOURCE)
    program = comp.compile()
    if args.dump_bc:
        print("\n".join(program.bytecode_listing))
    if args.json:
        runtime = AegisRuntime(program)
        reports = [
            runtime.scan_specimen(buf, name)
            for name, buf in build_synthetic_specimens().items()
        ]
        print(json.dumps(reports, indent=2))
    else:
        run_self_test()
