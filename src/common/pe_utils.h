#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace aolf::pe
{
    struct SectionView
    {
        const std::uint8_t* data = nullptr;
        std::uintptr_t rva = 0;
        std::size_t size = 0;
    };

    struct RuntimeFuncRange
    {
        std::uintptr_t beginRva = 0;
        std::uintptr_t endRva = 0;
    };

    inline const IMAGE_NT_HEADERS64* GetNtHeaders(const std::uint8_t* imageBase) noexcept
    {
        if (!imageBase) return nullptr;
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(imageBase);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
        if (dos->e_lfanew <= 0 || dos->e_lfanew > 0x100000) return nullptr;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(imageBase + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;
        if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return nullptr;
        return nt;
    }

    inline bool RvaRangeInImage(std::size_t imageSize, std::uintptr_t rva, std::size_t len) noexcept
    {
        return rva <= imageSize && len <= (imageSize - rva);
    }

    // Returns the first matching PE section (important for SteamStub images that append a small secondary .text).
    inline SectionView FindSection(const std::uint8_t* imageBase, const char* sectionName) noexcept
    {
        const auto* nt = GetNtHeaders(imageBase);
        if (!nt) return {};
        const std::size_t imageSize = nt->OptionalHeader.SizeOfImage;
        const auto* sec = IMAGE_FIRST_SECTION(nt);
        const std::size_t wantLen = std::strlen(sectionName);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
            char name[9]{};
            std::memcpy(name, sec->Name, 8);
            if (std::strlen(name) == wantLen && std::memcmp(name, sectionName, wantLen) == 0) {
                const std::size_t sz = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : sec->SizeOfRawData;
                if (!RvaRangeInImage(imageSize, sec->VirtualAddress, sz)) return {};
                return { imageBase + sec->VirtualAddress, sec->VirtualAddress, sz };
            }
        }
        return {};
    }

    inline std::vector<RuntimeFuncRange> ReadRuntimeFunctions(const std::uint8_t* imageBase)
    {
        std::vector<RuntimeFuncRange> out;
        const auto* nt = GetNtHeaders(imageBase);
        if (!nt) return out;
        const std::size_t imageSize = nt->OptionalHeader.SizeOfImage;
        const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (!dir.VirtualAddress || dir.Size < sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)) return out;
        if (!RvaRangeInImage(imageSize, dir.VirtualAddress, dir.Size)) return out;

        const std::size_t count = dir.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
        const auto* table = reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(imageBase + dir.VirtualAddress);
        out.reserve(count);
        for (std::size_t i = 0; i < count; ++i) {
            if (table[i].BeginAddress == 0 && table[i].EndAddress == 0) continue;
            if (table[i].BeginAddress < table[i].EndAddress && table[i].EndAddress <= imageSize) {
                out.push_back({ table[i].BeginAddress, table[i].EndAddress });
            }
        }
        std::sort(out.begin(), out.end(), [](const RuntimeFuncRange& a, const RuntimeFuncRange& b) {
            return a.beginRva < b.beginRva;
        });
        return out;
    }

    inline const RuntimeFuncRange* FindRuntimeFunction(
        const std::vector<RuntimeFuncRange>& funcs, std::uintptr_t rva) noexcept
    {
        auto it = std::upper_bound(funcs.begin(), funcs.end(), rva, [](std::uintptr_t val, const RuntimeFuncRange& r) {
            return val < r.beginRva;
        });
        if (it == funcs.begin()) return nullptr;
        --it;
        return (rva >= it->beginRva && rva < it->endRva) ? &(*it) : nullptr;
    }

    inline std::string DescribeAddressModule(const void* addr)
    {
        if (!addr) return "<null>";
        HMODULE mod = nullptr;
        if (!GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                static_cast<LPCWSTR>(addr), &mod) ||
            !mod) {
            return "<unknown>";
        }
        wchar_t path[MAX_PATH * 4]{};
        const DWORD len = GetModuleFileNameW(mod, path, static_cast<DWORD>(std::size(path) - 1));
        if (len == 0) return "<unknown>";
        const wchar_t* base = path;
        for (DWORD i = 0; i < len; ++i) {
            if (path[i] == L'\\' || path[i] == L'/') base = path + i + 1;
        }
        char utf8[MAX_PATH * 2]{};
        const int n = WideCharToMultiByte(CP_UTF8, 0, base, -1, utf8, static_cast<int>(std::size(utf8)), nullptr, nullptr);
        return n > 0 ? std::string(utf8) : "<unknown>";
    }

    inline bool IsAddressInLoadedModule(const void* addr) noexcept
    {
        if (!addr) return false;
        HMODULE mod = nullptr;
        return GetModuleHandleExW(
                   GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                   static_cast<LPCWSTR>(addr), &mod) != 0 &&
               mod != nullptr;
    }

    // Validates a foreign vtable hook target: must be committed executable memory and not inside our own module.
    // Allows both other loaded DLLs and VirtualAlloc'd trampolines/JIT thunks.
    inline bool IsExecutableForeignTarget(const void* addr, const void* selfAddress) noexcept
    {
        if (!addr) return false;
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(addr, &mbi, sizeof(mbi)) == 0) return false;
        if (mbi.State != MEM_COMMIT) return false;
        const DWORD prot = mbi.Protect;
        if ((prot & (PAGE_GUARD | PAGE_NOACCESS)) != 0) return false;
        constexpr DWORD kExecMask =
            PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        if ((prot & kExecMask) == 0) return false;

        HMODULE selfMod = nullptr;
        HMODULE targetMod = nullptr;
        if (selfAddress &&
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                static_cast<LPCWSTR>(selfAddress), &selfMod) &&
            selfMod &&
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                static_cast<LPCWSTR>(addr), &targetMod) &&
            targetMod == selfMod) {
            return false;
        }
        return true;
    }
}  // namespace aolf::pe
