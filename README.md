# safetyhook-lite

A minimal-dependency fork of [safetyhook](https://github.com/cursey/safetyhook) v0.7.0.

safetyhook is a great hooking library and I've been using it for a long time. The only thing  
that bugged me is how heavy its Zydis dependency is compared to how little of it is actually  
used.

## The problem

safetyhook calls exactly two Zydis functions:

- `ZydisDecoderInit`
- `ZydisDecoderDecodeInstruction`

and reads only these fields:

- `length`
- `raw.disp{size, offset, value}`
- `raw.imm[0]{size, offset, value}`
- `meta.category`
- `meta.branch_type`

That tiny surface still drags in roughly 500 KB of decoder tables and code.

## What this repo does

Replaces Zydis with `lite_decoder.hpp`, a ~9 KB table-driven x86-64 length decoder (HDE64  
scope, not a disassembler), and drops three things that weren't pulling their weight:

- **32-bit support** — this build is x86-64 only
- **`VmtHook` / `VmHook`** — C++ only, dead weight here
- **Linux support​** — upstream only documented Windows in its README

|                          | stock  | lite   |
| ------------------------ | ------ | ------ |
| `.text`, MinGW `-O2` x64 | 673 KB | 74 KB  |
| `.exe`, MSVC `/O2` x64   | 770 KB | 195 KB |

The rest of the API is unchanged. `create_inline`, `create_mid`, `InlineHook` and `MidHook`  
work exactly as before, and there is no Zydis to configure or link.

## Verification

The decoder is not hand-waved. It was checked against Zydis itself:

- every byte offset of every `.text` section in 4075 System32 binaries (1.4 billion  
  instructions) — all fields identical, zero mismatches
- a synthetic sweep over every opcode × prefix × ModRM combination, plus VEX/EVEX/XOP
- 160 functional assertions (real API hooks, hand-written prologues, mid hooks), passing on  
  both the stock and the lite build

## License

BSL-1.0, same as upstream.
