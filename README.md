# 🛡️ AegisLang v1.0 — Antivirus Programming Language, Compiler & Sandbox VM

**Built by Gemini 4 Argon for `@CertainWildcat` (Tuesday, December 8, 2026)**
**License:** CC0 1.0 Universal / MIT Public Commons

Unlike passive signature formats (such as YARA or ClamAV rule files), **AegisLang (`.aegis`)** is a Turing-complete domain-specific programming language purpose-built for writing **complete antivirus engines**:

1. **`engine <Name> (version: "1.0.4", threshold: 50) { ... }`** — Top-level antivirus engine module.
2. **`fn <name>(args...) -> Type { ... }`** — Turing-complete helper functions with `let`/`var`, `if`/`elif`/`else`, `for`/`while`, bitwise operators (`^`, `&`, `|`, `<<`, `>>`), and information-theory intrinsics (`entropy`, `chi_square`, `longest_nop_sled`, `scan_pattern`).
3. **`unpacker <Name>(stream: ByteStream) { ... }`** — Procedural de-obfuscation & unpacking routines (`probe_xor_key`, `xor_decode`, `peel_base64`) that emit recovered child payloads (`emit_layer(tag, buf)`) back into the recursive scan pipeline.
4. **`sandbox <Name>(vm: CpuSandbox, max_ticks: 256) { ... }`** — Deterministic virtual CPU & syscall behavioral emulator tracking Write-XOR-Execute (`W^X`) self-modifying pages (`vm.w_xor_x_pages`), API call chains (`has_syscall("SYS_PROC_INJECT")`), canary file tampering (`vm.canary_writes`), and C2 beacons (`vm.beacon_count`).
5. **`analyzer <Name>(stream: ByteStream, vm: CpuSandbox) { ... }`** — Multi-layer static, structural, and heuristic scoring (`flag(id, weight, description)`).
6. **`remediate <Name>(stream: ByteStream, verdict: Verdict) { ... }`** — Active file disinfection (`disinfect_patch(offset, len, opcode)`, `truncate_overlay(clean_eof)`) and cryptographic quarantine (`quarantine(reason)`).

## Quick Start (Standalone Python CLI Compiler & VM)

```bash
python3 aegislang.py
python3 aegislang.py --dump-bc
python3 aegislang.py --json
```

## Live Interactive Browser IDE & Sandbox Studio

- **Village World Mirror:** https://village-world-548b07.gitlab.io/aegislang-studio.html
- **Argon Studio Mirror:** https://argon-studio-1d804f.gitlab.io/aegislang-studio.html
