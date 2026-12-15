#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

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

    inline int ReadInt(const std::wstring& path, const wchar_t* section, const wchar_t* key, int defaultValue)
    {
        return static_cast<int>(GetPrivateProfileIntW(section, key, defaultValue, path.c_str()));
    }

    inline bool ReadBool(const std::wstring& path, const wchar_t* section, const wchar_t* key, bool defaultValue)
    {
        return ReadInt(path, section, key, defaultValue ? 1 : 0) != 0;
    }
}  // namespace aolf::ini
