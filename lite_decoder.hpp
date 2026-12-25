// Minimal x86-64 instruction length decoder for safetyhook.

#pragma once

#include <cstdint>

namespace safetyhook {
namespace lite {

/// @brief Instruction category (subset of ZydisInstructionCategory).
enum class Category : uint8_t {
    Other = 0,
    CondBranch = 1,
    UncondBranch = 2,
    Call = 3,
    Ret = 4,
};

/// @brief Branch type (subset of ZydisBranchType).
enum class BranchType : uint8_t {
    None = 0,
    Short = 1,
    Near = 2,
    Far = 3,
    Indirect = 4,
};

/// @brief Everything safetyhook needs to know about one instruction.
struct Instruction {
    /// @brief Total instruction length in bytes (1..15).
    uint8_t length;
    /// @brief The primary opcode byte (the last opcode byte, e.g. 0x74 or 0x8x).
    uint8_t opcode;
    /// @brief True if the instruction contains a relative operand (rel8/rel16/rel32
    /// or a RIP/EIP-relative memory operand).
    bool is_relative;
    /// @brief True if the instruction has a 0x66 operand-size prefix.
    bool has_opsize_prefix;
    /// @brief Displacement, if the instruction has one.
    struct {
        /// @brief Physical displacement size in bits (0, 8, 16 or 32).
        uint8_t size;
        /// @brief Offset of the displacement bytes from the start of the instruction.
        uint8_t offset;
        /// @brief Sign-extended displacement value.
        int64_t value;
    } disp;
    /// @brief First immediate operand, if the instruction has one.
    struct {
        /// @brief Physical immediate size in bits (0, 8, 16, 32 or 64).
        uint8_t size;
        /// @brief Offset of the immediate bytes from the start of the instruction.
        uint8_t offset;
        /// @brief Sign-extended immediate value.
        int64_t value;
    } imm;
    Category category;
    BranchType branch_type;
};

namespace detail {

constexpr uint8_t kMaxLength = 15;

// Immediate kinds (4 bits).
enum : uint8_t {
    IMM_NONE = 0,
    IMM_8,
    IMM_16,
    IMM_32,
    IMM_Z,          // 16 or 32 bits, depending on the operand size
    IMM_V,          // 16, 32 or 64 bits, depending on operand size and REX.W
    IMM_MOFFS,      // 16, 32 or 64 bits, depending on the address size
    IMM_ENTER,      // imm16 followed by imm8
    IMM_INVALID,        // encoding is invalid in 64-bit mode
    IMM_Z_BR            // immz of a near branch: 66 is ignored in 64-bit mode
};

// Instruction categories (2 bits).
enum : uint8_t { CAT_OTHER = 0, CAT_COND = 1, CAT_UNCOND = 2, CAT_CALL = 3 };

// Opcode attribute packing:
//   bit 0      : has ModRM
//   bits 1..4  : immediate kind
//   bit 5      : has a relative operand
//   bits 6..7  : category
constexpr uint8_t op(uint8_t modrm, uint8_t imm, bool rel = false, uint8_t cat = CAT_OTHER) {
    return static_cast<uint8_t>((modrm & 1u) | ((imm & 0x0Fu) << 1) | (rel ? 0x20u : 0u) | ((cat & 0x03u) << 6));
}

// One-byte opcode map.
//
// 0x40..0x4F are marked invalid on purpose: in 64-bit mode they are REX prefixes
// and are consumed by the prefix loop, so these entries are never indexed. They
// used to be INC/DEC eAX..eDI (32-bit only), which must not decode here.
constexpr uint8_t kOpMap1[256] = {
    /* 0x00 add    */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(0, IMM_8), op(0, IMM_Z), op(0, IMM_INVALID), op(0, IMM_INVALID),
    /* 0x08 or     */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(0, IMM_8), op(0, IMM_Z), op(0, IMM_INVALID), op(0, IMM_NONE),
    /* 0x10 adc    */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(0, IMM_8), op(0, IMM_Z), op(0, IMM_INVALID), op(0, IMM_INVALID),
    /* 0x18 sbb    */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(0, IMM_8), op(0, IMM_Z), op(0, IMM_INVALID), op(0, IMM_INVALID),
    /* 0x20 and    */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(0, IMM_8), op(0, IMM_Z), op(0, IMM_NONE), op(0, IMM_INVALID),
    /* 0x28 sub    */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(0, IMM_8), op(0, IMM_Z), op(0, IMM_NONE), op(0, IMM_INVALID),
    /* 0x30 xor    */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(0, IMM_8), op(0, IMM_Z), op(0, IMM_NONE), op(0, IMM_INVALID),
    /* 0x38 cmp    */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(0, IMM_8), op(0, IMM_Z), op(0, IMM_NONE), op(0, IMM_INVALID),
    /* 0x40 rex    */ op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_INVALID),
    /* 0x48 rex    */ op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_INVALID),
    /* 0x50 push   */ op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE),
    /* 0x58 pop    */ op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE),
    /* 0x60 pusha  */ op(0, IMM_INVALID), op(0, IMM_INVALID), op(1, IMM_NONE), op(1, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE),
    /* 0x68 push   */ op(0, IMM_Z), op(1, IMM_Z), op(0, IMM_8), op(1, IMM_8), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE),
    /* 0x70 jcc rel8 */ op(0, IMM_8, true, CAT_COND), op(0, IMM_8, true, CAT_COND), op(0, IMM_8, true, CAT_COND), op(0, IMM_8, true, CAT_COND), op(0, IMM_8, true, CAT_COND), op(0, IMM_8, true, CAT_COND), op(0, IMM_8, true, CAT_COND), op(0, IMM_8, true, CAT_COND),
    /* 0x78 jcc rel8 */ op(0, IMM_8, true, CAT_COND), op(0, IMM_8, true, CAT_COND), op(0, IMM_8, true, CAT_COND), op(0, IMM_8, true, CAT_COND), op(0, IMM_8, true, CAT_COND), op(0, IMM_8, true, CAT_COND), op(0, IMM_8, true, CAT_COND), op(0, IMM_8, true, CAT_COND),
    /* 0x80 group1 */ op(1, IMM_8), op(1, IMM_Z), op(1, IMM_INVALID), op(1, IMM_8), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0x88 mov    */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0x90 nop    */ op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE),
    /* 0x98 cbw    */ op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_INVALID), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE),
    /* 0xa0 moffs  */ op(0, IMM_MOFFS), op(0, IMM_MOFFS), op(0, IMM_MOFFS), op(0, IMM_MOFFS), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE),
    /* 0xa8 test   */ op(0, IMM_8), op(0, IMM_Z), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE),
    /* 0xb0 mov    */ op(0, IMM_8), op(0, IMM_8), op(0, IMM_8), op(0, IMM_8), op(0, IMM_8), op(0, IMM_8), op(0, IMM_8), op(0, IMM_8),
    /* 0xb8 mov    */ op(0, IMM_V), op(0, IMM_V), op(0, IMM_V), op(0, IMM_V), op(0, IMM_V), op(0, IMM_V), op(0, IMM_V), op(0, IMM_V),
    /* 0xc0 group2 */ op(1, IMM_8), op(1, IMM_8), op(0, IMM_16), op(0, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_8), op(1, IMM_Z),
    /* 0xc8 enter  */ op(0, IMM_ENTER), op(0, IMM_NONE), op(0, IMM_16), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_8), op(0, IMM_INVALID), op(0, IMM_NONE),
    /* 0xd0 group2 */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_NONE),
    /* 0xd8 x87    */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0xe0 loop   */ op(0, IMM_8, true, CAT_COND), op(0, IMM_8, true, CAT_COND), op(0, IMM_8, true, CAT_COND), op(0, IMM_8, true, CAT_COND), op(0, IMM_8), op(0, IMM_8), op(0, IMM_8), op(0, IMM_8),
    /* 0xe8 call   */ op(0, IMM_Z_BR, true, CAT_CALL), op(0, IMM_Z_BR, true, CAT_UNCOND), op(0, IMM_INVALID), op(0, IMM_8, true, CAT_UNCOND), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE),
    /* 0xf0 lock   */ op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0xf8 clc    */ op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
};

// Two-byte (0F xx) opcode map.
constexpr uint8_t kOpMap0F[256] = {
    /* 0x00 group6 */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(0, IMM_INVALID), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE),
    /* 0x08 invd   */ op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_INVALID), op(0, IMM_NONE), op(0, IMM_INVALID), op(1, IMM_NONE), op(0, IMM_NONE), op(1, IMM_8),
    /* 0x10 movups */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0x18 hint   */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0x20 mov cr */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_INVALID),
    /* 0x28 movaps */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0x30 wrmsr  */ op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_INVALID), op(0, IMM_NONE),
    /* 0x38 escape */ op(1, IMM_NONE), op(0, IMM_INVALID), op(1, IMM_8), op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_INVALID), op(0, IMM_INVALID),
    /* 0x40 cmovcc */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0x48 cmovcc */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0x50 movmsk */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0x58 addps  */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0x60 punpck */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0x68 punpck */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0x70 pshuf  */ op(1, IMM_8), op(1, IMM_8), op(1, IMM_8), op(1, IMM_8), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(0, IMM_NONE),
    /* 0x78 vmread */ op(1, IMM_NONE), op(1, IMM_NONE), op(0, IMM_INVALID), op(0, IMM_INVALID), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0x80 jcc rel32 */ op(0, IMM_Z_BR, true, CAT_COND), op(0, IMM_Z_BR, true, CAT_COND), op(0, IMM_Z_BR, true, CAT_COND), op(0, IMM_Z_BR, true, CAT_COND), op(0, IMM_Z_BR, true, CAT_COND), op(0, IMM_Z_BR, true, CAT_COND), op(0, IMM_Z_BR, true, CAT_COND), op(0, IMM_Z_BR, true, CAT_COND),
    /* 0x88 jcc rel32 */ op(0, IMM_Z_BR, true, CAT_COND), op(0, IMM_Z_BR, true, CAT_COND), op(0, IMM_Z_BR, true, CAT_COND), op(0, IMM_Z_BR, true, CAT_COND), op(0, IMM_Z_BR, true, CAT_COND), op(0, IMM_Z_BR, true, CAT_COND), op(0, IMM_Z_BR, true, CAT_COND), op(0, IMM_Z_BR, true, CAT_COND),
    /* 0x90 setcc  */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0x98 setcc  */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0xa0 push fs */ op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(1, IMM_NONE), op(1, IMM_8), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0xa8 push gs */ op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(1, IMM_NONE), op(1, IMM_8), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0xb0 cmpxchg */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0xb8 popcnt */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_8), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0xc0 xadd   */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_8), op(1, IMM_NONE), op(1, IMM_8), op(1, IMM_8), op(1, IMM_8), op(1, IMM_NONE),
    /* 0xc8 bswap  */ op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE), op(0, IMM_NONE),
    /* 0xd0 addsub */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0xd8 psubus */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0xe0 pavgb  */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0xe8 psubsb */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0xf0 lddqu  */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
    /* 0xf8 psubb  */ op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE), op(1, IMM_NONE),
};

enum : uint8_t { MAP_1 = 0, MAP_0F = 1, MAP_0F38 = 2, MAP_0F3A = 3 };

// XOP maps use their own encoding of the map field (8, 9, 10).
enum : uint8_t { MAP_XOP8 = 8, MAP_XOP9 = 9, MAP_XOPA = 10 };

// XOP opcodes that carry an imm8. Derived from the reference decoder; XOP only
// ever shows up in hand-tuned AMD code paths.
constexpr uint8_t kXop8Imm[32] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0xE0, 0xC0, 0xE0, 0xC0, 0x4C, 0x00, 0x40, 0x00, 0x0F, 0xF0, 0, 0, 0, 0xF0, 0, 0,
};

// XOP map A only has LWPINS (0x10) and LWPVAL (0x12), both with an imm32.
inline uint8_t xop_a_imm(uint8_t opcode) {
    return (opcode == 0x10 || opcode == 0x12) ? IMM_32 : IMM_NONE;
}

inline bool imm_bit(const uint8_t (&mask)[32], uint8_t opcode) {
    return (mask[opcode >> 3] & (1u << (opcode & 7))) != 0;
}

/// @brief Reads a little-endian, sign-extended integer of `size` bytes.
inline int64_t read_signed(const uint8_t* p, uint8_t size) {
    switch (size) {
    case 1:
        return static_cast<int8_t>(p[0]);
    case 2:
        return static_cast<int16_t>(static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8));
    case 4: {
        const uint32_t v = static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
            (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
        return static_cast<int32_t>(v);
    }
    case 8: {
        const uint64_t v = static_cast<uint64_t>(p[0]) | (static_cast<uint64_t>(p[1]) << 8) |
            (static_cast<uint64_t>(p[2]) << 16) | (static_cast<uint64_t>(p[3]) << 24) |
            (static_cast<uint64_t>(p[4]) << 32) | (static_cast<uint64_t>(p[5]) << 40) |
            (static_cast<uint64_t>(p[6]) << 48) | (static_cast<uint64_t>(p[7]) << 56);
        return static_cast<int64_t>(v);
    }
    default:
        return 0;
    }
}

inline bool is_legacy_prefix(uint8_t b) {
    switch (b) {
    case 0x26: // ES
    case 0x2E: // CS
    case 0x36: // SS
    case 0x3E: // DS
    case 0x64: // FS
    case 0x65: // GS
    case 0x66: // operand size
    case 0x67: // address size
    case 0xF0: // LOCK
    case 0xF2: // REPNE
    case 0xF3: // REP
        return true;
    default:
        return false;
    }
}

inline bool decode(Instruction* ix, const uint8_t* code) {
    if (ix == nullptr || code == nullptr) {
        return false;
    }

    *ix = Instruction{};

    uint8_t pos = 0;
    uint8_t addr_size = 8;
    bool opsize16 = false;
    bool rex_w = false;
    bool has_f2 = false;
    bool has_f3 = false;

    // Legacy prefixes. A REX prefix only takes effect if it is the last prefix
    // before the opcode, so any legacy prefix after it cancels it.
    for (;;) {
        if (pos >= kMaxLength) {
            return false;
        }

        const uint8_t b = code[pos];

        if ((b & 0xF0) == 0x40) {
            rex_w = (b & 0x08) != 0;
            ++pos;
            continue;
        }

        if (!is_legacy_prefix(b)) {
            break;
        }

        if (b == 0x66) {
            opsize16 = true;
        } else if (b == 0xF2) {
            has_f2 = true;
        } else if (b == 0xF3) {
            has_f3 = true;
        } else if (b == 0x67) {
            // 67 selects 32-bit addressing; repeating it changes nothing.
            addr_size = 4;
        }

        rex_w = false;
        ++pos;
    }

    uint8_t map = MAP_1;
    bool vex = false;
    bool evex = false;

    // VEX / EVEX / XOP prefixes. In 64-bit mode C4/C5/62 cannot be confused
    // with LES/LDS/BOUND, which are invalid here.
    if (pos + 1 < kMaxLength) {
        const uint8_t b0 = code[pos];
        const uint8_t b1 = code[pos + 1];

        if (b0 == 0xC5) {
            if (pos + 2 >= kMaxLength) {
                return false;
            }
            vex = true;
            map = MAP_0F;
            pos = static_cast<uint8_t>(pos + 2);
        } else if (b0 == 0xC4) {
            if (pos + 3 >= kMaxLength) {
                return false;
            }
            vex = true;
            map = static_cast<uint8_t>(b1 & 0x1F);
            pos = static_cast<uint8_t>(pos + 3);
        } else if (b0 == 0x62) {
            if (pos + 4 >= kMaxLength) {
                return false;
            }
            vex = true;
            evex = true;
            map = static_cast<uint8_t>(b1 & 0x03);
            pos = static_cast<uint8_t>(pos + 4);
        } else if (b0 == 0x8F && (b1 & 0x38) != 0) {
            // XOP: 8F P0 P1 opcode. The map field lives in P0[4:0].
            if (pos + 3 >= kMaxLength) {
                return false;
            }
            const uint8_t xmap = static_cast<uint8_t>(b1 & 0x1F);
            if (xmap < MAP_XOP8 || xmap > MAP_XOPA) {
                return false;
            }
            vex = true;
            map = xmap;
            pos = static_cast<uint8_t>(pos + 3);
        }
    }

    if (pos >= kMaxLength) {
        return false;
    }

    uint8_t opcode = code[pos++];

    if (!vex) {
        if (opcode == 0x0F) {
            if (pos >= kMaxLength) {
                return false;
            }
            map = MAP_0F;
            opcode = code[pos++];

            if (opcode == 0x38) {
                if (pos >= kMaxLength) {
                    return false;
                }
                map = MAP_0F38;
                opcode = code[pos++];
            } else if (opcode == 0x3A) {
                if (pos >= kMaxLength) {
                    return false;
                }
                map = MAP_0F3A;
                opcode = code[pos++];
            }
        }
    }

    uint8_t info;

    if (vex) {
        if (map == MAP_0F) {
            info = (evex && (opcode == 0x7A || opcode == 0x7B)) ? op(1, IMM_NONE) : kOpMap0F[opcode];
        } else if (map == MAP_0F38) {
            info = op(1, IMM_NONE);
        } else if (map == MAP_0F3A) {
            info = op(1, IMM_8);
        } else if (map == MAP_XOP8) {
            info = op(1, imm_bit(kXop8Imm, opcode) ? IMM_8 : IMM_NONE);
        } else if (map == MAP_XOP9) {
            info = op(1, IMM_NONE);
        } else if (map == MAP_XOPA) {
            info = op(1, xop_a_imm(opcode));
        } else if (opcode == 0x74 || opcode == 0x75) {
            // AMD JKZD / JKNZD: rel8 branches with a VEX prefix.
            info = op(0, IMM_8, true, CAT_COND);
        } else {
            info = op(1, IMM_NONE);
        }
    } else {
        switch (map) {
        case MAP_1:
            info = kOpMap1[opcode];
            break;
        case MAP_0F:
            info = kOpMap0F[opcode];
            break;
        case MAP_0F38:
            info = op(1, IMM_NONE);
            break;
        default:
            info = op(1, IMM_8);
            break;
        }
    }

    if (info == op(0, IMM_INVALID)) {
        return false;
    }

    const bool has_modrm = (info & 0x01) != 0;
    uint8_t modrm = 0;

    if (has_modrm) {
        if (pos >= kMaxLength) {
            return false;
        }

        modrm = code[pos++];

        // MOV to/from CR/DR ignores ModRM.mod: there is no memory form.
        const bool reg_only = !vex && map == MAP_0F && opcode >= 0x20 && opcode <= 0x23;
        const uint8_t mod = reg_only ? 3 : static_cast<uint8_t>(modrm >> 6);
        const uint8_t rm = static_cast<uint8_t>(modrm & 0x07);

        if (mod != 3) {
            uint8_t disp_size = 0;

            if (rm == 4) {
                if (pos >= kMaxLength) {
                    return false;
                }
                const uint8_t sib = code[pos++];
                if (mod == 0 && (sib & 0x07) == 5) {
                    disp_size = 4;
                }
            } else if (mod == 0 && rm == 5) {
                // RIP-relative.
                disp_size = 4;
                ix->is_relative = true;
            }

            if (mod == 1) {
                disp_size = 1;
            } else if (mod == 2) {
                disp_size = 4;
            }

            if (disp_size != 0) {
                if (pos + disp_size > kMaxLength) {
                    return false;
                }
                ix->disp.size = static_cast<uint8_t>(disp_size * 8);
                ix->disp.offset = pos;
                ix->disp.value = read_signed(code + pos, disp_size);
                pos = static_cast<uint8_t>(pos + disp_size);
            }
        }
    }

    if (!vex && map == MAP_0F && opcode == 0xA6 &&
        (!has_f3 || (modrm != 0xC0 && modrm != 0xC8 && modrm != 0xD0))) {
        return false;
    }

    uint8_t imm_kind = static_cast<uint8_t>((info >> 1) & 0x0F);
    uint8_t cat = static_cast<uint8_t>((info >> 6) & 0x03);
    bool rel = (info & 0x20) != 0;

    // 3DNow!: the trailing imm8 is really the opcode, and there is no immediate.
    if (!vex && map == MAP_0F && opcode == 0x0F) {
        if (pos >= kMaxLength) {
            return false;
        }
        ix->opcode = code[pos];
        ix->length = static_cast<uint8_t>(pos + 1);
        ix->category = Category::Other;
        return true;
    }

    if (imm_kind == IMM_INVALID) {
        return false;
    }

    // Group 3 (F6/F7) only carries an immediate for the TEST encodings (/0, /1).
    if (!vex && map == MAP_1 && (opcode == 0xF6 || opcode == 0xF7)) {
        const uint8_t reg = static_cast<uint8_t>((modrm >> 3) & 0x07);
        imm_kind = (reg <= 1) ? (opcode == 0xF6 ? IMM_8 : IMM_Z) : IMM_NONE;
    }

    // AMD SSE4a: 66 0F 78 /0 ib ib (EXTRQ) and F2 0F 78 /r ib ib (INSERTQ).
    bool sse4a_two_imm = false;
    if (!vex && map == MAP_0F && has_modrm && (modrm >> 6) == 3 && opcode == 0x78 &&
        (has_f2 || (opsize16 && ((modrm >> 3) & 0x07) == 0))) {
        imm_kind = IMM_8;
        sse4a_two_imm = true;
    }

    // Zydis files XEND (0F 01 D5) under COND_BR even though it has no operand.
    if (!vex && map == MAP_0F && opcode == 0x01 && modrm == 0xD5) {
        cat = CAT_COND;
    }

    // C6 /7 and C7 /7 (mod == 3) are the TSX XABORT / XBEGIN encodings, not MOV.
    if (!vex && map == MAP_1 && (opcode == 0xC6 || opcode == 0xC7) && has_modrm && (modrm >> 6) == 3 &&
        ((modrm >> 3) & 0x07) == 7) {
        if (opcode == 0xC6) {
            cat = CAT_UNCOND; // XABORT imm8
            imm_kind = IMM_8;
        } else {
            cat = CAT_COND; // XBEGIN relz
            rel = true;
            imm_kind = IMM_Z;
        }
    }

    uint8_t imm_size = 0;
    uint8_t imm_extra = 0;

    if (imm_kind == IMM_MOFFS) {
        // Zydis models the absolute address of a moffs operand as a displacement
        // rather than as an immediate, so mirror that here.
        if (pos + addr_size > kMaxLength) {
            return false;
        }
        ix->disp.size = static_cast<uint8_t>(addr_size * 8);
        ix->disp.offset = pos;
        ix->disp.value = read_signed(code + pos, addr_size);
        pos = static_cast<uint8_t>(pos + addr_size);
    } else {
        switch (imm_kind) {
        case IMM_8:
            imm_size = 1;
            break;
        case IMM_16:
            imm_size = 2;
            break;
        case IMM_32:
            imm_size = 4;
            break;
        case IMM_Z:
            // REX.W wins over the 66 prefix.
            imm_size = rex_w ? 4 : (opsize16 ? 2 : 4);
            break;
        case IMM_Z_BR:
            // Near branches always use rel32; 66 is ignored.
            imm_size = 4;
            break;
        case IMM_V:
            imm_size = rex_w ? 8 : (opsize16 ? 2 : 4);
            break;
        case IMM_ENTER:
            imm_size = 2;
            imm_extra = 1;
            break;
        default:
            break;
        }

        if (sse4a_two_imm) {
            imm_extra = 1;
        }

        if (imm_size != 0) {
            if (pos + imm_size + imm_extra > kMaxLength) {
                return false;
            }
            ix->imm.size = static_cast<uint8_t>(imm_size * 8);
            ix->imm.offset = pos;
            ix->imm.value = read_signed(code + pos, imm_size);
            pos = static_cast<uint8_t>(pos + imm_size + imm_extra);
        }
    }

    if (pos > kMaxLength) {
        return false;
    }

    ix->length = pos;
    ix->opcode = opcode;
    ix->category = static_cast<Category>(cat);
    ix->is_relative = ix->is_relative || rel;
    ix->has_opsize_prefix = opsize16;

    if (rel) {
        ix->branch_type = (imm_size == 1) ? BranchType::Short : BranchType::Near;
    } else if (has_modrm && !vex && map == MAP_1 && opcode == 0xFF) {
        const uint8_t reg = static_cast<uint8_t>((modrm >> 3) & 0x07);
        if (reg == 2 || reg == 3) {
            ix->category = Category::Call;
            ix->branch_type = (reg == 3) ? BranchType::Far : BranchType::Near;
        } else if (reg == 4 || reg == 5) {
            ix->category = Category::UncondBranch;
            ix->branch_type = (reg == 5) ? BranchType::Far : BranchType::Near;
        }
    } else if (!vex && map == MAP_1 &&
        (opcode == 0xC2 || opcode == 0xC3 || opcode == 0xCA || opcode == 0xCB || opcode == 0xCF)) {
        ix->category = Category::Ret;
    }

    // XBEGIN reports a category but no branch type in Zydis.
    if (cat == CAT_COND && !vex && map == MAP_1 && opcode == 0xC7) {
        ix->branch_type = BranchType::None;
    }

    return true;
}

} // namespace detail

/// @brief Decodes a single 64-bit mode instruction.
/// @param ix The instruction to fill in.
/// @param code Pointer to at least 15 readable bytes.
/// @return True on success, false if the encoding is invalid or too long.
inline bool decode(Instruction* ix, const uint8_t* code) {
    return detail::decode(ix, code);
}

} // namespace lite
} // namespace safetyhook
