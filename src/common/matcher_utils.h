#pragma once

#include "pe_utils.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace aolf::match
{
    inline constexpr std::size_t kNotFound = static_cast<std::size_t>(-1);

    inline std::int32_t ReadI32(const std::uint8_t* p) noexcept
    {
        std::int32_t v = 0;
        std::memcpy(&v, p, sizeof(v));
        return v;
    }

    inline std::uint32_t ReadU32(const std::uint8_t* p) noexcept
    {
        std::uint32_t v = 0;
        std::memcpy(&v, p, sizeof(v));
        return v;
    }

    inline std::uint64_t ReadU64(const std::uint8_t* p) noexcept
    {
        std::uint64_t v = 0;
        std::memcpy(&v, p, sizeof(v));
        return v;
    }

    inline bool InRange(std::uintptr_t rva, std::uintptr_t baseRva, std::size_t size) noexcept
    {
        return rva >= baseRva && (rva - baseRva) < size;
    }

    inline std::uintptr_t DecodeRel32(std::uintptr_t nextInstrRva, const std::uint8_t* dispPtr) noexcept
    {
        return static_cast<std::uintptr_t>(
            static_cast<std::intptr_t>(nextInstrRva) + static_cast<std::intptr_t>(ReadI32(dispPtr)));
    }

    inline std::size_t FindBytes(
        const std::uint8_t* hay,
        std::size_t hayLen,
        std::size_t start,
        std::size_t end,
        const std::uint8_t* needle,
        std::size_t needleLen) noexcept
    {
        if (!hay || !needle || needleLen == 0) return kNotFound;
        if (end > hayLen) end = hayLen;
        if (start >= end || (end - start) < needleLen) return kNotFound;
        const std::size_t limit = end - needleLen;
        const std::uint8_t first = needle[0];
        for (std::size_t i = start; i <= limit; ++i) {
            if (hay[i] == first && std::memcmp(hay + i, needle, needleLen) == 0) {
                return i;
            }
        }
        return kNotFound;
    }

    struct PeImageView
    {
        const std::uint8_t* imageBase = nullptr;
        pe::SectionView text{};
        pe::SectionView rdata{};
        pe::SectionView data{};
        std::vector<pe::RuntimeFuncRange> pdata;
    };

    inline bool BuildImageView(const std::uint8_t* imageBase, PeImageView& out)
    {
        out = {};
        if (!imageBase) return false;
        out.imageBase = imageBase;
        out.text = pe::FindSection(imageBase, ".text");
        out.rdata = pe::FindSection(imageBase, ".rdata");
        out.data = pe::FindSection(imageBase, ".data");
        out.pdata = pe::ReadRuntimeFunctions(imageBase);
        return out.text.data != nullptr && out.text.size > 0 && !out.pdata.empty();
    }

    inline std::vector<std::uint64_t> CandidatePointerBases(const PeImageView& img)
    {
        std::vector<std::uint64_t> bases;
        const auto live = reinterpret_cast<std::uint64_t>(img.imageBase);
        if (live != 0) bases.push_back(live);

        if (const auto* nt = pe::GetNtHeaders(img.imageBase)) {
            const std::uint64_t pref = nt->OptionalHeader.ImageBase;
            if (pref != live) bases.push_back(pref);
        }
        constexpr std::uint64_t kDefaultBase = 0x140000000ull;
        bool hasDefault = false;
        for (const auto b : bases) {
            if (b == kDefaultBase) hasDefault = true;
        }
        if (!hasDefault) bases.push_back(kDefaultBase);
        return bases;
    }

    inline std::vector<std::uintptr_t> FindRipRefs(
        const std::uint8_t* textBytes,
        std::uintptr_t textRva,
        std::size_t textSize,
        std::uintptr_t targetRva)
    {
        std::vector<std::uintptr_t> refs;
        if (!textBytes || textSize < 7) return refs;
        for (std::size_t i = 2; i + 4 <= textSize; ++i) {
            if ((textBytes[i - 1] & 0xC7u) != 0x05u) continue;
            const std::uint8_t op = textBytes[i - 2];
            if (op != 0x8D && op != 0x8B && op != 0x89 && op != 0x83 && op != 0x39 && op != 0x3B) {
                continue;
            }
            const std::uintptr_t nextRva = textRva + i + 4;
            if (DecodeRel32(nextRva, textBytes + i) == targetRva) {
                refs.push_back(textRva + i - 2);
            }
        }
        return refs;
    }

    inline std::vector<std::uintptr_t> FindCallSitesTo(const PeImageView& img, std::uintptr_t targetRva)
    {
        std::vector<std::uintptr_t> sites;
        if (!img.text.data || img.text.size < 5) return sites;
        for (std::size_t i = 0; i + 5 <= img.text.size; ++i) {
            if (img.text.data[i] != 0xE8) continue;
            const std::uintptr_t siteRva = img.text.rva + i;
            if (DecodeRel32(siteRva + 5, img.text.data + i + 1) != targetRva) continue;
            if (!img.pdata.empty() && !pe::FindRuntimeFunction(img.pdata, siteRva)) continue;
            sites.push_back(siteRva);
        }
        return sites;
    }

    // Locates an MSVC x64 primary vtable (offset == 0) in .rdata via its RTTI TypeDescriptor in .data.
    // Returns 0 if .data is unavailable or the vtable cannot be uniquely resolved.
    inline std::uintptr_t FindVtableByRtti(
        const PeImageView& img, const char* mangledClassName, std::uint64_t* outPtrBase = nullptr)
    {
        if (!img.rdata.data || !img.data.data || !mangledClassName || !mangledClassName[0]) return 0;

        const std::string needle = std::string(".?AV") + mangledClassName + "@@";
        const std::size_t needleLen = needle.size() + 1;  // include NUL terminator
        const std::size_t nameOff = FindBytes(
            img.data.data, img.data.size, 0, img.data.size,
            reinterpret_cast<const std::uint8_t*>(needle.c_str()), needleLen);
        if (nameOff == kNotFound || nameOff < 0x10) return 0;

        const auto tdRva = static_cast<std::uint32_t>(img.data.rva + nameOff - 0x10);
        std::uint8_t colHead[16]{};
        const std::uint32_t sig = 1u;
        const std::uint32_t off = 0u;
        const std::uint32_t cdOff = 0u;
        std::memcpy(colHead + 0, &sig, 4);
        std::memcpy(colHead + 4, &off, 4);
        std::memcpy(colHead + 8, &cdOff, 4);
        std::memcpy(colHead + 12, &tdRva, 4);

        const auto bases = CandidatePointerBases(img);
        std::size_t colPos = 0;
        std::uintptr_t foundVt = 0;
        std::uint64_t foundBase = 0;
        int hits = 0;
        while (colPos + 16 <= img.rdata.size) {
            const std::size_t cOff = FindBytes(img.rdata.data, img.rdata.size, colPos, img.rdata.size, colHead, 16);
            if (cOff == kNotFound) break;
            const std::uintptr_t colRva = img.rdata.rva + cOff;
            for (const std::uint64_t base : bases) {
                const std::uint64_t colVa = base + colRva;
                std::uint8_t ptrBytes[8]{};
                std::memcpy(ptrBytes, &colVa, 8);
                std::size_t pPos = 0;
                while (pPos + 8 <= img.rdata.size) {
                    const std::size_t pOff = FindBytes(img.rdata.data, img.rdata.size, pPos, img.rdata.size, ptrBytes, 8);
                    if (pOff == kNotFound) break;
                    if ((pOff & 7u) == 0 && pOff + 16 <= img.rdata.size) {
                        foundVt = img.rdata.rva + pOff + 8;
                        foundBase = base;
                        ++hits;
                    }
                    pPos = pOff + 8;
                }
            }
            colPos = cOff + 4;
        }
        if (hits != 1) return 0;
        if (outPtrBase) *outPtrBase = foundBase;
        return foundVt;
    }

    inline std::uintptr_t ReadVtableSlotRva(
        const PeImageView& img, std::uintptr_t vtRva, std::size_t slot, std::uint64_t ptrBase) noexcept
    {
        if (!img.rdata.data || vtRva < img.rdata.rva) return 0;
        const std::size_t off = (vtRva - img.rdata.rva) + slot * 8u;
        if (off + 8u > img.rdata.size) return 0;
        const std::uint64_t va = ReadU64(img.rdata.data + off);
        if (va < ptrBase) return 0;
        return static_cast<std::uintptr_t>(va - ptrBase);
    }
}  // namespace aolf::match
