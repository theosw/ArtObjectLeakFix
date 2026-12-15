// ArtObjectLeakFix: standalone universal SKSE64 engine bugfix plugin.
// Fixes ModelReferenceEffect::DetachImpl leaving orphaned artObject3D nodes attached
// to actor skeletons, cleans up accumulated zombie ModelReferenceEffects in ProcessLists,
// and deduplicates save-baked duplicate BSFadeNode orphans on the player skeleton.
// Supports Skyrim SE 1.5.97, AE 1.6.x, and AE 1.7.x in a single DLL with zero CommonLib,
// zero Address Library, zero hardcoded offsets, and zero save-file footprint.

#include "art_object_leak_fix.h"
#include "common/detour.h"
#include "common/ini.h"
#include "common/logger.h"
#include "common/matcher_utils.h"
#include "common/skse_abi.h"

#include <algorithm>
#include <cstdint>

namespace
{
    aolf::ArtLeakConfig g_cfg{};
    bool g_deferredInstalled = false;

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

    void LoadConfig()
    {
        const std::wstring iniPath = aolf::ini::GetPluginIniPath(L"ArtObjectLeakFix.ini");
        g_cfg.enabled = aolf::ini::ReadBool(iniPath, L"General", L"Enabled", true);
        g_cfg.detachOrphanFix = aolf::ini::ReadBool(iniPath, L"General", L"DetachOrphanFix", true);
        g_cfg.zombieMreCleanup = aolf::ini::ReadBool(iniPath, L"General", L"ZombieMRECleanup", true);
        g_cfg.playerFadeNodeDedup = aolf::ini::ReadBool(iniPath, L"General", L"PlayerFadeNodeDedup", true);
        g_cfg.duplicateThreshold = static_cast<std::uint32_t>(
            std::max(2, aolf::ini::ReadInt(iniPath, L"General", L"DuplicateThreshold", 4)));
        g_cfg.pruneIntervalFrames = static_cast<std::uint32_t>(
            std::max(32, aolf::ini::ReadInt(iniPath, L"General", L"PruneIntervalFrames", 256)));
    }

    void InstallDeferred()
    {
        if (g_deferredInstalled) return;
        g_deferredInstalled = true;
        // Deferred hook runs at kDataLoaded so ENB, Community Shaders, ReShade,
        // SPS, Hitch Hunter, and other Main::Draw hooks install first and stay preserved.
        aolf::InstallDeferred(g_cfg);
    }

    void OnSkseMessage(aolf::skse::SKSEMessage* msg)
    {
        if (!msg) return;
        switch (msg->type) {
            case aolf::skse::kMessage_DataLoaded:
                aolf::Log("kDataLoaded received");
                InstallDeferred();
                break;
            case aolf::skse::kMessage_PostLoadGame:
                aolf::ArmPostLoadPrune();
                aolf::LogSummary("kPostLoadGame");
                break;
            case aolf::skse::kMessage_NewGame:
                aolf::ArmPostLoadPrune();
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

    LoadConfig();
    aolf::hook::GlobalPool().Initialize(skse);

    const auto* exeBase = reinterpret_cast<const std::uint8_t*>(GetModuleHandleW(nullptr));
    aolf::match::PeImageView img{};
    if (!aolf::match::BuildImageView(exeBase, img)) {
        aolf::Log("[Init] [warn] could not parse SkyrimSE.exe PE sections; aborting hook install");
        return true;
    }

    aolf::InstallLoadTime(img, g_cfg);

    auto* messaging = static_cast<aolf::skse::SKSEMessagingInterface*>(
        skse->QueryInterface(aolf::skse::kInterface_Messaging));
    if (messaging && messaging->RegisterListener &&
        messaging->RegisterListener(skse->GetPluginHandle(), "SKSE", OnSkseMessage)) {
        aolf::Log("[Init] registered SKSE messaging listener (Main::Draw chain armed for kDataLoaded)");
    } else {
        aolf::Log("[Init] [warn] SKSE messaging interface unavailable; deferred Main::Draw chain skipped");
    }

    return true;
}

}  // extern "C"

BOOL APIENTRY DllMain(HMODULE, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_DETACH) {
        aolf::LogSummary("shutdown");
        aolf::GlobalLogger().Close();
    }
    return TRUE;
}
