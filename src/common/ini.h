#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cwctype>
#include <optional>
#include <string>

namespace aolf::ini
{
    // Resolves `<PluginName>.ini` beside the plugin DLL first (works under MO2 USVFS, Vortex,
    // and direct installs), falling back to `<exeDir>\Data\SKSE\Plugins\<iniFileName>`.
    inline std::wstring GetPluginIniPath(const wchar_t* iniFileName)
    {
        HMODULE selfMod = nullptr;
        if (GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCWSTR>(&GetPluginIniPath), &selfMod) &&
            selfMod) {
            std::wstring dllBuf(MAX_PATH * 4, L'\0');
            const DWORD n = GetModuleFileNameW(selfMod, dllBuf.data(), static_cast<DWORD>(dllBuf.size() - 1));
            if (n > 0 && n < dllBuf.size() - 1) {
                dllBuf.resize(n);
                const std::size_t slash = dllBuf.find_last_of(L"\\/");
                if (slash != std::wstring::npos) {
                    dllBuf.resize(slash + 1);
                    const std::wstring candidate = dllBuf + iniFileName;
                    if (GetFileAttributesW(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) {
                        return candidate;
                    }
                }
            }
        }

        std::wstring buf(MAX_PATH * 4, L'\0');
        const DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size() - 1));
        buf.resize(len);
        const std::size_t slash = buf.find_last_of(L"\\/");
        if (slash != std::wstring::npos) {
            buf.resize(slash);
        }
        return buf + L"\\Data\\SKSE\\Plugins\\" + iniFileName;
    }

    inline std::optional<std::wstring> TryReadRaw(const std::wstring& path, const wchar_t* section, const wchar_t* key)
    {
        static constexpr wchar_t kSentinel[] = L"\x01__AOLF_MISSING__\x01";
        wchar_t buf[256]{};
        const DWORD n = GetPrivateProfileStringW(
            section, key, kSentinel, buf, static_cast<DWORD>(std::size(buf)), path.c_str());
        if (n == 0) return std::wstring{};
        std::wstring s(buf, n);
        if (s == kSentinel) return std::nullopt;

        // Strip trailing inline comment starting with ';' or '#' and trim whitespace.
        const std::size_t commentPos = s.find_first_of(L";#");
        if (commentPos != std::wstring::npos) {
            s.resize(commentPos);
        }
        std::size_t start = 0;
        while (start < s.size() && std::iswspace(s[start])) ++start;
        std::size_t end = s.size();
        while (end > start && std::iswspace(s[end - 1])) --end;
        return s.substr(start, end - start);
    }

    inline bool HasKey(const std::wstring& path, const wchar_t* section, const wchar_t* key)
    {
        return TryReadRaw(path, section, key).has_value();
    }

    // Strict signed integer parser: rejects empty, negative (when minVal >= 0), trailing garbage,
    // or overflow values back to defaultValue, then clamps to [minVal, maxVal].
    inline std::int64_t ReadClampedInt(
        const std::wstring& path,
        const wchar_t* section,
        const wchar_t* key,
        std::int64_t defaultValue,
        std::int64_t minVal,
        std::int64_t maxVal,
        bool* outValidPresent = nullptr)
    {
        if (outValidPresent) *outValidPresent = false;
        const auto raw = TryReadRaw(path, section, key);
        if (!raw || raw->empty()) return std::clamp(defaultValue, minVal, maxVal);

        errno = 0;
        wchar_t* endPtr = nullptr;
        const long long parsed = std::wcstoll(raw->c_str(), &endPtr, 10);
        if (errno == ERANGE || endPtr == raw->c_str() || *endPtr != L'\0') {
            return std::clamp(defaultValue, minVal, maxVal);
        }
        if (parsed < 0 && minVal >= 0) {
            return std::clamp(defaultValue, minVal, maxVal);
        }
        if (outValidPresent) *outValidPresent = true;
        return std::clamp<std::int64_t>(parsed, minVal, maxVal);
    }

    inline std::optional<bool> TryReadBool(const std::wstring& path, const wchar_t* section, const wchar_t* key)
    {
        const auto raw = TryReadRaw(path, section, key);
        if (!raw || raw->empty()) return std::nullopt;

        std::wstring lower = *raw;
        for (wchar_t& c : lower) c = static_cast<wchar_t>(std::towlower(c));
        if (lower == L"true" || lower == L"yes" || lower == L"on") return true;
        if (lower == L"false" || lower == L"no" || lower == L"off") return false;

        errno = 0;
        wchar_t* endPtr = nullptr;
        const long long parsed = std::wcstoll(lower.c_str(), &endPtr, 10);
        if (errno == ERANGE || endPtr == lower.c_str() || *endPtr != L'\0') {
            return std::nullopt;
        }
        return parsed != 0;
    }

    inline bool ReadBool(const std::wstring& path, const wchar_t* section, const wchar_t* key, bool defaultValue)
    {
        return TryReadBool(path, section, key).value_or(defaultValue);
    }
}  // namespace aolf::ini
