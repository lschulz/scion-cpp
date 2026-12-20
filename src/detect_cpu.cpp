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

#include "scion/detect_cpu.hpp"

#if SCION_CPU_X86_64
    #if defined(_MSC_VER) || defined(__INTEL_COMPILER)
        #include <array>
        #include <intrin.h>
    #elif defined(__GNUC__)
        #include <cpuid.h>
    #endif
#elif SCION_CPU_ARM64 || SCION_CPU_ARM32
    #if defined(__linux__)
        #include <asm/hwcap.h>
        #include <sys/auxv.h>
    #elif defined(_WIN32)
        #include "windows/include.h"
    #endif
#elif SCION_CPU_RISCV64 || SCION_CPU_RISCV32
    // TODO
#endif

namespace scion {

// XSAVE support for MXCSR, XMM, YMM registers, and AVX enabled.
static constexpr unsigned long long XCR0_MASK_AVX = 0x06;
// Everything in XCR0_MASK_AVX, XSAVE support for k0-k7 and ZMM registers, and
// AVX-512 enabled.
static constexpr unsigned long long XCR0_MASK_AVX512 = XCR0_MASK_AVX | 0xe0;

#if SCION_CPU_X86_64 && (defined(_MSC_VER) || defined(__INTEL_COMPILER))

static CpuFeatures detectCpuFeatures()
{
    CpuFeatures feat = {
        .arch = CpuArch::x86_64,
        .x86 = X86CpuFeatures{},
    };

    std::array<int, 4> cpuid = {};
    __cpuid(cpuid.data(), 0x80000000);
    int maxExt = cpuid[0] & ~0x80000000;
    if (maxExt >= 7) {
        __cpuid(cpuid.data(), 0x80000007);
        feat.x86.invariantTsc = !!((cpuid[3] >> 8) & 1);
    }

    __cpuid(cpuid.data(), 0);
    const int maxLeaf = cpuid[0];

    __cpuid(cpuid.data(), 1);
    bool avxEnb = false, avx512Enb = false;
    if ((cpuid[2] >> 27) & 1) { // OSXSAVE
        // Check if OS enabled AVX/AVX-512
        const auto xcr0 = _xgetbv(0);
        avxEnb = (xcr0 & XCR0_MASK_AVX) == XCR0_MASK_AVX;
        avx512Enb = (xcr0 & XCR0_MASK_AVX512) == XCR0_MASK_AVX512;
    }
    feat.x86.sse     = !!((cpuid[3] >> 25) & 1);
    feat.x86.sse2    = !!((cpuid[3] >> 26) & 1);
    feat.x86.sse3    = !!((cpuid[2] >> 0) & 1);
    feat.x86.sse4_1  = !!((cpuid[2] >> 19) & 1);
    feat.x86.sse4_2  = !!((cpuid[2] >> 20) & 1);
    feat.x86.avx     = avxEnb && ((cpuid[2] >> 28) & 1);
    feat.x86.aes     = !!((cpuid[2] >> 25) & 1);
    feat.x86.rdrand  = !!((cpuid[2] >> 30) & 1);
    if (maxLeaf >= 7) {
        feat.x86.avx2    = avxEnb && ((cpuid[1] >> 5) & 1);
        feat.x86.avx512f = avx512Enb && ((cpuid[1] >> 16) & 1);
        feat.x86.rdseed  = !!((cpuid[1] >> 18) & 1);
        feat.x86.sha     = !!((cpuid[1] >> 29) & 1);
    }
    return feat;
}

#elif SCION_CPU_X86_64 && defined(__GNUC__)

// Read extended control register 0 (XCR0).
static unsigned long long readXcr0()
{
    // Inline assembly because _xgetbv() would require compiling with -mxsave.
    unsigned int eax, edx;
    __asm__ volatile("xgetbv": "=a"(eax), "=d"(edx) : "c"(0));
    return ((unsigned long long)edx << 32) | eax;
}

static CpuFeatures detectCpuFeatures()
{
    CpuFeatures feat = {
        .arch = CpuArch::x86_64,
        .x86 = X86CpuFeatures{},
    };

    unsigned int eax, ebx, ecx, edx;
    bool avxEnb = false, avx512Enb = false;
    if (__get_cpuid(0x80000007, &eax, &ebx, &ecx, &edx)) {
        feat.x86.invariantTsc = !!((edx >> 8) & 1);
    }
    if (__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
        if ((ecx >> 27) & 1) { // OSXSAVE
            // Check if OS enabled AVX/AVX-512
            const auto xcr0 = readXcr0();
            avxEnb = (xcr0 & XCR0_MASK_AVX) == XCR0_MASK_AVX;
            avx512Enb = (xcr0 & XCR0_MASK_AVX512) == XCR0_MASK_AVX512;
        }
        feat.x86.sse     = !!((edx >> 25) & 1);
        feat.x86.sse2    = !!((edx >> 26) & 1);
        feat.x86.sse3    = !!((ecx >> 0) & 1);
        feat.x86.sse4_1  = !!((ecx >> 19) & 1);
        feat.x86.sse4_2  = !!((ecx >> 20) & 1);
        feat.x86.avx     = avxEnb && ((ecx >> 28) & 1);
        feat.x86.aes     = !!((ecx >> 25) & 1);
        feat.x86.rdrand  = !!((ecx >> 30) & 1);
    }
    if (__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
        feat.x86.avx2    = avxEnb && ((ebx >> 5) & 1);
        feat.x86.avx512f = avx512Enb && ((ebx >> 16) & 1);
        feat.x86.rdseed  = !!((ebx >> 18) & 1);
        feat.x86.sha     = !!((ebx >> 29) & 1);
    }
    return feat;
}

#elif SCION_CPU_ARM64 || SCION_CPU_ARM32

static CpuFeatures detectCpuFeatures()
{
    CpuFeatures feat = {
    #if SCION_CPU_ARM64
        .arch = CpuArch::arm64,
    #else
        .arch = CpuArch::arm32,
    #endif
        .arm = ArmCpuFeatures{},
    };

#if defined(__linux__)
    const auto hwcap = getauxval(AT_HWCAP);
    const auto hwcap2 = getauxval(AT_HWCAP2);
    #if SCION_CPU_ARM64
        feat.arm.neon = !!(hwcap && HWCAP_ASIMD);
        feat.arm.aes = !!(hwcap && HWCAP_AES);
        feat.arm.pmull = !!(hwcap && HWCAP_PMULL);
        feat.arm.sha1 = !!(hwcap && HWCAP_SHA1);
        feat.arm.sha2 = !!(hwcap && HWCAP_SHA2);
        feat.arm.crc32 = !!(hwcap && HWCAP_CRC32);
        #ifdef HWCAP_ATOMICS
            feat.arm.atomics = !!(hwcap && HWCAP_ATOMICS);
        #endif
        #ifdef HWCAP_SHA3
            feat.arm.atomics = !!(hwcap && HWCAP_SHA3);
        #endif
        #ifdef HWCAP_SHA512
            feat.arm.atomics = !!(hwcap && HWCAP_SHA512);
        #endif
        #ifdef HWCAP_SVE
            feat.arm.atomics = !!(hwcap && HWCAP_SVE);
        #endif
        #ifdef HWCAP2_SVE2
            feat.arm.atomics = !!(hwcap2 && HWCAP2_SVE2);
        #endif
        #ifdef HWCAP2_RNG
            feat.arm.atomics = !!(hwcap2 && HWCAP2_RNG);
        #endif
    #else // SCION_CPU_ARM32
        feat.arm.neon = !!(hwcap && HWCAP_ASIMD);
        #ifdef HWCAP2_AES
            feat.arm.aes = !!(hwcap2 && HWCAP2_AES);
            feat.arm.pmull = !!(hwcap2 && HWCAP2_PMULL);
            feat.arm.sha1 = !!(hwcap2 && HWCAP2_SHA1);
            feat.arm.sha2 = !!(hwcap2 && HWCAP2_SHA2);
            feat.arm.crc32 = !!(hwcap2 && HWCAP2_CRC32);
        #endif
    #endif

#elif defined(_WIN32)
    feat.neon = !!IsProcessorFeaturePresent(PF_ARM_NEON_INSTRUCTIONS_AVAILABLE);
    const auto crypto = !!IsProcessorFeaturePresent(PF_ARM_NEON_INSTRUCTIONS_AVAILABLE);
    feat.arm.aes = crypto;
    feat.arm.pmull = crypto;
    feat.arm.sha1 = crypto;
    feat.arm.sha2 = crypto;
    feat.arm.crc32 = !!IsProcessorFeaturePresent(PF_ARM_V8_CRC32_INSTRUCTIONS_AVAILABLE);
    #ifdef PF_ARM_V81_ATOMIC_INSTRUCTIONS_AVAILABLE
        feat.atomic = !!IsProcessorFeaturePresent(PF_ARM_V81_ATOMIC_INSTRUCTIONS_AVAILABLE);
    #endif
    #ifdef PF_ARM_SVE_INSTRUCTIONS_AVAILABLE
        feat.sve = !!IsProcessorFeaturePresent(PF_ARM_SVE_INSTRUCTIONS_AVAILABLE);
    #endif
    #ifdef PF_ARM_SVE2_INSTRUCTIONS_AVAILABLE
        feat.sve2 = !!IsProcessorFeaturePresent(PF_ARM_SVE2_INSTRUCTIONS_AVAILABLE);
    #endif

#elif SCION_CPU_ARM64
    feat.arm.neon = 1; // always present on ARM64

#elif SCION_CPU_RISV64 || SCION_CPU_RISV32

static CpuFeatures detectCpuFeatures()
{
    CpuFeatures feat = {
    #if SCION_CPU_RISV64
        .arch = CpuArch::riscv64,
    #else
        .arch = CpuArch::riscv32,
    #endif
        .riscv = RiscvCpuFeatures{},
    };
    return feat;
}

#endif
    return feat;
}

#else

static CpuFeatures detectCpuFeatures()
{
    return CpuFeatures{
        .arch = CpuArch::Unknown,
        .unknown = UnknownCpuFeatures{},
    };
}

#endif

CpuFeatures getCpuFeatures()
{
    static const auto cpuFeatures = detectCpuFeatures();
    return cpuFeatures;
}

} // namespace scion
