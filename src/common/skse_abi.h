#pragma once

#include <cstddef>
#include <cstdint>

namespace aolf::skse
{
    using PluginHandle = std::uint32_t;

    struct PluginInfo
    {
        static constexpr std::uint32_t kInfoVersion = 1;
        std::uint32_t infoVersion;
        const char* name;
        std::uint32_t version;
    };

    struct SKSEInterface
    {
        std::uint32_t skseVersion;
        std::uint32_t runtimeVersion;
        std::uint32_t editorVersion;
        std::uint32_t isEditor;
        void* (*QueryInterface)(std::uint32_t id);
        PluginHandle (*GetPluginHandle)();
        std::uint32_t (*GetReleaseIndex)();
        const void* (*GetPluginInfo)(const char* name);
    };

    struct SKSEMessage
    {
        const char* sender;
        std::uint32_t type;
        std::uint32_t dataLen;
        void* data;
    };

    struct SKSEMessagingInterface
    {
        std::uint32_t interfaceVersion;
        bool (*RegisterListener)(PluginHandle listener, const char* sender, void (*handler)(SKSEMessage*));
    };

    // Verified against skse64_1_5_97.dll, skse64_1_6_1170.dll, and skse64_1_7_104.dll:
    // TaskDelegate has NO virtual destructor; vtable[0] is Run() and vtable[1] is Dispose().
    class TaskDelegate
    {
    public:
        virtual void Run() = 0;
        virtual void Dispose() = 0;
    };

    struct SKSETaskInterface
    {
        static constexpr std::uint32_t kInterfaceVersion = 2;
        std::uint32_t interfaceVersion;
        void (*AddTask)(TaskDelegate* task);
        void (*AddUITask)(void* task);
    };
    static_assert(offsetof(SKSETaskInterface, AddTask) == 8);

    struct SKSEPluginVersionData
    {
        static constexpr std::uint32_t kVersion = 1;

        // versionIndependenceEx flags (matches ianpatt/skse64 PluginAPI.h)
        static constexpr std::uint32_t kVersionIndependentEx_NoStructUse = 1u << 0;

        // versionIndependence flags (matches ianpatt/skse64 PluginAPI.h)
        static constexpr std::uint32_t kVersionIndependent_AddressLibraryPostAE = 1u << 0;
        static constexpr std::uint32_t kVersionIndependent_Signatures = 1u << 1;
        static constexpr std::uint32_t kVersionIndependent_StructsPost629 = 1u << 2;

        std::uint32_t dataVersion;
        std::uint32_t pluginVersion;
        char name[256];
        char author[256];
        char supportEmail[252];
        std::uint32_t versionIndependenceEx;
        std::uint32_t versionIndependence;
        std::uint32_t compatibleVersions[16];
        std::uint32_t seVersionRequired;
    };
    static_assert(sizeof(SKSEPluginVersionData) == 0x350);

    // SKSE interface IDs
    inline constexpr std::uint32_t kInterface_Task = 4;
    inline constexpr std::uint32_t kInterface_Messaging = 5;

    // SKSE message types
    inline constexpr std::uint32_t kMessage_PostLoad = 0;
    inline constexpr std::uint32_t kMessage_PostPostLoad = 1;
    inline constexpr std::uint32_t kMessage_PreLoadGame = 2;
    inline constexpr std::uint32_t kMessage_PostLoadGame = 3;
    inline constexpr std::uint32_t kMessage_SaveGame = 4;
    inline constexpr std::uint32_t kMessage_DeleteGame = 5;
    inline constexpr std::uint32_t kMessage_InputLoaded = 6;
    inline constexpr std::uint32_t kMessage_NewGame = 7;
    inline constexpr std::uint32_t kMessage_DataLoaded = 8;

    constexpr std::uint32_t MakePluginVersion(
        std::uint32_t major, std::uint32_t minor, std::uint32_t patch, std::uint32_t build = 0) noexcept
    {
        return ((major & 0xFFu) << 24) | ((minor & 0xFFu) << 16) | ((patch & 0xFFu) << 8) | (build & 0xFFu);
    }

    constexpr bool IsGogRuntimeSubversion(std::uint32_t runtimeVersion) noexcept
    {
        return (runtimeVersion & 0xFu) == 1u;
    }

    inline constexpr std::uint32_t kPluginVersion = MakePluginVersion(1, 0, 1, 0);
    inline constexpr const char* kPluginVersionString = "1.0.1";
}  // namespace aolf::skse
