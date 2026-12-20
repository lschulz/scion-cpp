// Copyright (c) 2024-2026 Lars-Christian Schulz
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

#include <cstdint>

#if defined(__x86_64__) || defined(_M_X64)
    #define SCION_CPU_X86_64 1
#elif defined(__aarch64__) || defined(_M_ARM64)
    #define SCION_CPU_ARM64 1
#elif defined(__arm__) || defined(_M_ARM)
    #define SCION_CPU_ARM32 1
#elif defined(__riscv) && __riscv_xlen == 64
    #define SCION_CPU_RISCV64 1
#elif defined(__riscv) && __riscv_xlen == 32
    #define SCION_CPU_RISCV32 1
#endif

namespace scion {

enum CpuArch
{
    Unknown = 0,
    x86_64,
    arm32,
    arm64,
    riscv32,
    riscv64,
};

struct UnknownCpuFeatures {};

struct X86CpuFeatures
{
    std::uint32_t invariantTsc : 1;
    std::uint32_t sse : 1;
    std::uint32_t sse2 : 1;
    std::uint32_t sse3 : 1;
    std::uint32_t sse4_1 : 1;
    std::uint32_t sse4_2 : 1;
    std::uint32_t avx : 1;
    std::uint32_t avx2 : 1;
    std::uint32_t avx512f : 1;
    std::uint32_t aes : 1;
    std::uint32_t rdrand : 1;
    std::uint32_t rdseed : 1;
    std::uint32_t sha : 1;
};

struct ArmCpuFeatures
{
    std::uint32_t neon : 1;
    std::uint32_t aes : 1;
    std::uint32_t pmull : 1;
    std::uint32_t sha1 : 1;
    std::uint32_t sha2 : 1;
    std::uint32_t sha3 : 1;
    std::uint32_t sha512 : 1;
    std::uint32_t crc32 : 1;
    std::uint32_t atomic : 1;
    std::uint32_t sve : 1;
    std::uint32_t sve2 : 1;
    std::uint32_t rng : 1;
};

struct RiscvCpuFeatures
{
    // TODO
};

struct CpuFeatures
{
    CpuArch arch;
    union {
        UnknownCpuFeatures unknown;
        X86CpuFeatures x86;
        ArmCpuFeatures arm;
        RiscvCpuFeatures riscv;
    };
};

/// \brief Get CPU architecture and supported features.
CpuFeatures getCpuFeatures();

} // namespace scion
