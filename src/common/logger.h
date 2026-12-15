#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shlobj.h>

#include "skse_abi.h"

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <string>

namespace aolf
{
    class Logger
    {
    public:
        void OpenSkseLog(const wchar_t* filename, std::uint32_t runtimeVersion = 0)
        {
            PWSTR docs = nullptr;
            if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Documents, 0, nullptr, &docs))) {
                const bool isGog = skse::IsGogRuntimeSubversion(runtimeVersion) ||
                                   (GetModuleHandleW(L"Galaxy64.dll") != nullptr);
                const wchar_t* gameFolder = isGog ? L"Skyrim Special Edition GOG" : L"Skyrim Special Edition";
                const std::wstring myGames = std::wstring(docs) + L"\\My Games";
                const std::wstring gameDir = myGames + L"\\" + gameFolder;
                const std::wstring skseDir = gameDir + L"\\SKSE";
                CreateDirectoryW(myGames.c_str(), nullptr);
                CreateDirectoryW(gameDir.c_str(), nullptr);
                CreateDirectoryW(skseDir.c_str(), nullptr);
                const std::wstring path = skseDir + L"\\" + filename;
                OpenPath(path.c_str());
                CoTaskMemFree(docs);
            }
        }

        void OpenPath(const wchar_t* path)
        {
            std::lock_guard guard(m_mutex);
            if (m_file) {
                std::fclose(m_file);
                m_file = nullptr;
            }
            m_file = _wfopen(path, L"w");
        }

        void Close()
        {
            std::lock_guard guard(m_mutex);
            if (m_file) {
                std::fclose(m_file);
                m_file = nullptr;
            }
        }

        void LogV(const char* fmt, va_list args)
        {
            std::lock_guard guard(m_mutex);
            if (!m_file) return;
            SYSTEMTIME t{};
            GetLocalTime(&t);
            std::fprintf(m_file, "[%02u:%02u:%02u.%03u] ", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
            std::vfprintf(m_file, fmt, args);
            std::fputc('\n', m_file);
            std::fflush(m_file);
        }

    private:
        std::mutex m_mutex;
        FILE* m_file = nullptr;
    };

    inline Logger& GlobalLogger()
    {
        // Intentionally leaked singleton so ExitProcess never deadlocks if a killed thread held m_mutex.
        static Logger* instance = new Logger();
        return *instance;
    }

    inline void Log(const char* fmt, ...)
    {
        va_list args;
        va_start(args, fmt);
        GlobalLogger().LogV(fmt, args);
        va_end(args);
    }
}  // namespace aolf
