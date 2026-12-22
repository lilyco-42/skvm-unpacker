# SkVM v1 notes

Observed on an Android ARM64 PIE built with LLVM 21.1.8 + Arkari passes plus custom SkVM sections.

## Sections

- `.skvmp.fn.v1.<name>` — array of 4-byte `B` thunks. Each thunk branches to a stub in `.skvmp.text`.
- `.skvmp.text` — VM stub area, interpreter, dispatch tables, S-box, and encrypted bytecode blobs.
- `.skvmp.stack` — NOBITS VM stack region.
- `.s<hex>.x` — small auxiliary code page.

## Stub layout

Each VM stub is six instructions:

```asm
sub sp, sp, #0x400
stp x16, x17, [sp, #0x80]
adr x16, <table>
mov w17, #<low16>        ; vm_index low
movk w17, #<high16>, lsl #16
b <dispatcher>            ; 0xd87890 in the sample
```

The thunk index (`w17`) is the initial byte offset into the VM bytecode stream.

## Bytecode stream encryption

Each byte at offset `i` is XORed with an 8-byte block keystream:

```text
pos   = rva + i
block = pos >> 3
h     = splitmix64_finalize(seed + block * 0x9e3779b97f4a7c15)
key   = (h >> ((pos & 7) * 8)) & 0xff
plain = cipher ^ key
```

`seed` is derived from the table RVA, encoded length and an integrity key recovered from the 32-byte table at RVA `0xd3a760`.

## Remaining work

The decrypted stream contains opcode tokens transformed through an S-box at RVA `0xd3a660` and a pair of 256-entry branch tables. Operand bytes are bit-packed; values `0..31` represent registers XORed with a per-table register mask (`(seed >> 37) % 31 + 1`; e.g. 13/8/19/20 for the four sample tables).

Observed handler classes: ~30 unique handlers, one dispatch point (`0xd28914` in the sample). Opcode `0x3f` is a native AArch64 escape: the next 4 bytes are a raw AArch64 instruction word (e.g. `0xfc190fe8` = `str d8, [sp, #-0x70]!`). Other opcodes encode register/base fields plus immediates or selectors; a full devirtualizer still needs the opcode-to-handler map and operand layouts.

## Verified token examples (from Unicorn probing)

| SBOX opcode | Bytes after SBOX | Observed effect |
|---|---|---|
| `0x3f` | 4 raw bytes | native AArch64 escape, e.g. `str d8,[sp,#-0x70]!` |
| `0x16` | 3 reg bytes + mode byte + u64 LE immediate | store pair (`stp`) at `[base + imm]` |
| `0x04` | 2 reg bytes + u64 LE immediate | add immediate (`rd = rn + imm`) |
| `0x05` | 2 reg bytes + u64 LE immediate | subtract immediate (`rd = rn - imm`) |
| `0x17` | branch operand | VM control flow branch (changes next bytecode offset) |
| `0x18` | 9 bytes | conditional branch (falls through when condition false) |
| `0x28` | none | exits VM and returns to guest target |
| `0x42` | reg byte + 18-byte encoded imm payload | constant/move load (e.g. `x8 = 0xd017`) |
| `0x43` | reg byte + 18-byte encoded imm payload | page-aligned address load (e.g. `adrp x2, 0x7b9000`) |
| `0x08` `0x09` `0x0a` | 2 reg bytes + 1 selector | 4-byte register ALU ops |
| `0x13` `0x1d` `0x2d` | 12-byte fields | flag/select operations (writes NZCV slot / registers) |
| `0x0e`, `0x1c`, `0x26`, `0x3c`, `0x3b` | small register fields | ALU/move operations on one or two guest registers |

Register fields store `reg ^ register_mask` and must be `<= 0x1f` after stream decryption. Handler selection also depends on offset parity; the two 256-entry branch tables at `0xd3a7b4` / `0xd3abb4` encode the same opcode classes, with parity variants for a few opcodes (`0x06..0x0a`, `0x3f`).

## Opcode to handler groups (sample binary)

- `0x04 0x05 0x3b 0x3c` → `0xd28d1c` (11B; immediate ALU/compare variants)
- `0x06..0x0a` → `0xd28d5c` / `0xd28cdc` (4B; parity-dependent register ops)
- `0x02 0x22 0x23` → `0xd28d9c` (3B)
- `0x03` → `0xd28e20` (5B)
- `0x0d` → `0xd28918` (1B no-operand)
- `0x0e` → `0xd28ee4` (2B)
- `0x0f..0x12 0x24 0x25` → `0xd289f4`
- `0x13 0x1c 0x1d 0x1e 0x2d 0x39` → `0xd28b9c` (12B; flag/data select ops)
- `0x15 0x16` → `0xd28978` (13B; store pair variants)
- `0x17 0x18 0x31 0x32` → `0xd28ad8` (branches, 10B conditional / branch form)
- `0x19 0x1a 0x2a 0x2b 0x33..0x36` → `0xd28b24`
- `0x1f 0x20 0x21` → `0xd28c1c`
- `0x28 0x29` → `0xd2cbc0` (VM exit/return)
- `0x3f` → `0xd28ddc` / `0xd28ea0` (native AArch64 escape, 5B)
- `0x42 0x43` → `0xd28bdc` (20B)
- other listed singles (`0x01/0x27`, `0x2c`, `0x2e..0x30`, `0x37/0x38`, `0x3d/0x3e`, `0x40/0x41`, `0x14`) map to their own wrappers.
- Remaining 189 S-box values map to the error trampoline `0xd2cc30` (unused decoys).
