# skvm-unpacker

> **授权声明**：本仓库允许对所有 SY program 逆向（包括脱壳、反虚拟化、静态/动态分析、修改与研究）；Reverse engineering of all SY programs is permitted.

Rust static inspector/decryptor for SkVM-protected ARM64 ELF binaries.

It parses `.skvmp.fn.v1.*` thunk sections, resolves thunk stubs and VM tables, and decrypts the SplitMix64-obfuscated bytecode streams. It does not execute the target.

## Features

- Parse AArch64 `B`/`ADR`/`MOVZ`/`MOVK` thunk stubs.
- Enumerate all SkVM thunk groups and their VM bytecode tables.
- Extract `.skvmp*` sections and `.s*.x` pages.
- Derive the per-table bytecode seed and decrypt the bitstream keystream.
- Emit JSON report with section hashes, thunk counts, table seeds and decrypted hashes.

## Usage

```bash
cargo run --release -- <protected-elf> --extract-dir out/
```

Output files include:

- `skvm-bytecode-<rva>.bin` — raw encrypted bytecode.
- `skvm-decrypted-<rva>.bin` — stream-decrypted bytecode.
- `skvmp.*.bin` — extracted VM sections.

## Format notes

See [`docs/format.md`](docs/format.md).

## Status

Bytecode stream decryption works for the inspected SkVM v1 sample. Full opcode/operand devirtualization is still in progress.

## License

MIT OR Apache-2.0.
