// ArtObjectLeakFix: standalone SKSE64 cleanup and detach-guard plugin.
// Part 1 (DetachGuard): chains onto ModelReferenceEffect::DetachImpl at kPostLoad and detaches
//   any artObject3D still parented after vanilla teardown.
// Part 2 (StuckEffectCleanup): periodically scans ProcessLists via SKSE TaskInterface under
//   Skyrim's own spinlock and marks stuck duplicate OwnedController infinite-lifetime
//   ModelReferenceEffects finished for normal vanilla teardown.
// Zero CommonLib, zero Address Library, zero .text patching, zero save-file footprint.

#include "art_object_leak_fix.h"
#include "common/ini.h"
#include "common/logger.h"
#include "common/matcher_utils.h"
#include "common/skse_abi.h"

#include <cstdint>

namespace
{
    aolf::ArtLeakConfig g_cfg{};

    void LogRuntimeBanner(const aolf::skse::SKSEInterface* skse)
    {
        const std::uint32_t rv = skse ? skse->runtimeVersion : 0;
        const unsigned major = (rv >> 24) & 0xFFu;
        const unsigned minor = (rv >> 16) & 0xFFu;
        const unsigned build = (rv >> 4) & 0xFFFu;
        const unsigned sub = rv & 0xFu;
        aolf::Log("ArtObjectLeakFix %s (MIT), runtime %u.%u.%u.%u (0x%08X), skse 0x%08X",
                  aolf::skse::kPluginVersionString, major, minor, build, sub, rv,
                  skse ? skse->skseVersion : 0);
    }

    void OnSkseMessage(aolf::skse::SKSEMessage* msg)
    {
        if (!msg) return;
        switch (msg->type) {
            case aolf::skse::kMessage_PostLoad:
                aolf::InstallPostLoad();
                break;
            case aolf::skse::kMessage_DataLoaded:
                aolf::Log("kDataLoaded received");
                aolf::StartCleanupScheduler();
                break;
            case aolf::skse::kMessage_PreLoadGame:
                aolf::OnPreLoadGame();
                break;
            case aolf::skse::kMessage_PostLoadGame:
                if (msg->data != nullptr) {
                    aolf::OnGameLoaded();
                    aolf::LogSummary("kPostLoadGame");
                }
                break;
            case aolf::skse::kMessage_NewGame:
                aolf::OnGameLoaded();
                aolf::LogSummary("kNewGame");
                break;
            case aolf::skse::kMessage_SaveGame:
                aolf::LogSummary("kSaveGame");
                break;
            default:
                break;
        }
    }
}  // namespace

extern "C" {

// Signature-scanning + struct-independent: SKSE 2.2.x and 2.3.x load this DLL without Address Library.
__declspec(dllexport) aolf::skse::SKSEPluginVersionData SKSEPlugin_Version = {
    aolf::skse::SKSEPluginVersionData::kVersion,
    aolf::skse::kPluginVersion,
    "ArtObjectLeakFix",
    "Theo",
    "",
    aolf::skse::SKSEPluginVersionData::kVersionIndependentEx_NoStructUse,
    aolf::skse::SKSEPluginVersionData::kVersionIndependent_Signatures,
    { 0 },
    0,
};

// SE 1.5.97 (SKSE 2.0.20) compatibility entry point.
__declspec(dllexport) bool SKSEPlugin_Query(const aolf::skse::SKSEInterface* skse, aolf::skse::PluginInfo* info)
{
    if (!info) return false;
    info->infoVersion = aolf::skse::PluginInfo::kInfoVersion;
    info->name = "ArtObjectLeakFix";
    info->version = aolf::skse::kPluginVersion;
    return skse && !skse->isEditor;
}

__declspec(dllexport) bool SKSEPlugin_Load(const aolf::skse::SKSEInterface* skse)
{
    aolf::GlobalLogger().OpenSkseLog(L"ArtObjectLeakFix.log", skse ? skse->runtimeVersion : 0);
    LogRuntimeBanner(skse);

    if (!skse || skse->isEditor) {
        aolf::Log("editor or null SKSE interface: nothing installed");
        return true;
    }

    const std::wstring iniPath = aolf::ini::GetPluginIniPath(L"ArtObjectLeakFix.ini");
    g_cfg = aolf::LoadConfigFromIni(iniPath, true);

    const auto* exeBase = reinterpret_cast<const std::uint8_t*>(GetModuleHandleW(nullptr));
    aolf::match::PeImageView img{};
    if (!aolf::match::BuildImageView(exeBase, img)) {
        aolf::Log("[Init] [warn] could not parse SkyrimSE.exe PE sections; aborting");
        return true;
    }

    const auto* taskIface = static_cast<const aolf::skse::SKSETaskInterface*>(
        skse->QueryInterface(aolf::skse::kInterface_Task));

    aolf::DiscoverLoadTime(img, g_cfg, taskIface);

    auto* messaging = static_cast<aolf::skse::SKSEMessagingInterface*>(
        skse->QueryInterface(aolf::skse::kInterface_Messaging));
    if (messaging && messaging->RegisterListener &&
        messaging->RegisterListener(skse->GetPluginHandle(), "SKSE", OnSkseMessage)) {
        aolf::Log("[Init] registered SKSE messaging listener (DetachGuard at kPostLoad, StuckEffectCleanup at kDataLoaded)");
    } else {
        aolf::Log("[Init] [warn] SKSE messaging interface unavailable; installing DetachGuard now and skipping cleanup scheduler");
        aolf::InstallPostLoad();
    }

    return true;
}

}  // extern "C"

BOOL APIENTRY DllMain(HMODULE, DWORD, LPVOID)
{
    // Intentionally empty: do not acquire mutexes, touch stdio, or wait on threadpool timers under the OS loader lock.
    // Logger flushes every line immediately, and ExitProcess reclaims OS resources cleanly.
    return TRUE;
}
