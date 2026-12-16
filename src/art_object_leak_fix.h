#pragma once

#include "common/matcher_utils.h"
#include "common/skse_abi.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>

namespace aolf
{
    struct ArtLeakConfig
    {
        bool enabled = true;
        bool detachGuard = true;
        bool stuckEffectCleanup = true;
        bool dryRun = false;
        std::uint32_t minDuplicates = 16;    // floor 4
        std::uint32_t minAgeSeconds = 30;    // floor 5
        std::uint32_t intervalSeconds = 30;  // floor 5
    };

    // Dynamically extracted/verified offsets from SkyrimSE.exe machine code.
    struct ArtLeakOffsets
    {
        // ModelReferenceEffect / ReferenceEffect / BSTempEffect
        std::uint32_t mreLifetime = 0x10;
        std::uint32_t mreAge = 0x20;
        std::uint32_t mreController = 0x30;
        std::uint32_t mreTarget = 0x38;
        std::uint32_t mreFinished = 0x40;
        std::uint32_t mreArtObject = 0xB8;
        std::uint32_t mreHitEffectArtData = 0xC0;
        std::uint32_t mreArtObject3D = 0xC8;
        std::uint32_t mreFlags = 0xD0;
        std::size_t mreDetachSlot = 0x3E;

        // NiRefObject / NiAVObject / NiNode (extracted from ModelReferenceEffect::DetachImpl)
        std::uint32_t niRefCount = 0x08;
        std::uint32_t niParent = 0x30;
        std::size_t niDeleteThisSlot = 1;
        std::size_t niDetachChild2Slot = 0x38;

        // ProcessLists (extracted from ReferenceEffect::GetRTTI callers)
        std::uint32_t processListsData = 0x108;
        std::uint32_t processListsSize = 0x118;
        std::uint32_t processListsLock = 0x120;
    };

    struct ArtLeakMatch
    {
        // Part 1: ModelReferenceEffect::DetachImpl orphan detachment guard
        bool detachFound = false;
        const char* detachFailReason = nullptr;
        bool usedDetachSiblingFallback = false;
        std::uintptr_t mreVtableRva = 0;
        std::uintptr_t mreDetachImplRva = 0;

        // Part 2: ProcessLists stuck OwnedController ModelReferenceEffect cleanup
        bool cleanupFound = false;
        const char* cleanupFailReason = nullptr;
        std::uintptr_t ownedControllerVtableRva = 0;
        std::uintptr_t ownedCameraControllerVtableRva = 0;
        std::uintptr_t isFinishedRva = 0;
        std::uintptr_t processListsPtrRva = 0;
        std::uintptr_t spinLockGuardCtorRva = 0;

        ArtLeakOffsets offsets{};
    };

    struct StuckCleanupParams
    {
        const void* mreVtable = nullptr;
        const void* ownedControllerVtable = nullptr;
        const void* ownedCameraControllerVtable = nullptr;
        std::uint32_t minDuplicates = 16;
        float minAgeSeconds = 30.0f;
        bool dryRun = false;
    };

    struct StuckGroupReport
    {
        std::uint32_t target = 0;
        const void* artObj = nullptr;
        std::uint32_t matchedCount = 0;
        std::uint32_t markedCount = 0;
        float youngestAge = 0.0f;
        float oldestAge = 0.0f;
    };

    struct DiagnosticGroupReport
    {
        std::uint32_t target = 0;
        const void* artObj = nullptr;
        std::uint32_t totalActiveCount = 0;
        std::uint32_t ownedCtrlCount = 0;
        std::uint32_t infiniteLifetimeCount = 0;
        std::uint32_t ageQualifiedCount = 0;
        const void* sampleCtrlVtable = nullptr;
        float sampleLifetime = 0.0f;
        float minAge = 0.0f;
        float maxAge = 0.0f;
        std::uint32_t sampleFlags = 0;
    };

    // Parses ArtObjectLeakFix.ini with strict signed clamping and disable-only legacy 1.0.0 key handling.
    ArtLeakConfig LoadConfigFromIni(const std::wstring& iniPath, bool logLegacyNotices = true);

    // Pure structural matcher: zero hardcoded RVAs, fails closed independently per subsystem.
    ArtLeakMatch FindAndVerifyArtLeakFix(const match::PeImageView& img);

    // Runtime lifecycle hooks (called from entry.cpp).
    void DiscoverLoadTime(
        const match::PeImageView& img,
        const ArtLeakConfig& cfg,
        const skse::SKSETaskInterface* taskIface);
    bool InstallPostLoad();
    bool StartCleanupScheduler();
    void OnPreLoadGame() noexcept;
    void OnGameLoaded() noexcept;
    void LogSummary(const char* phase);

    // Pure core helpers exposed directly for deterministic unit testing.
    using MreDetachFn_t = void (*)(void*);

    void ExecuteDetachOrphanFix(
        void* mre,
        MreDetachFn_t origDetach,
        const ArtLeakOffsets& off,
        std::atomic<std::uint64_t>* callsOut,
        std::atomic<std::uint64_t>* forcedOut,
        bool logFirstFew = false) noexcept;

    // Lock-friendly, allocation-free, log-free core scan.
    // Callers acquire ProcessLists::magicEffectsLock, call this, release the lock, then log reports.
    std::uint64_t MarkStuckOwnedMREs(
        void* const* entries,
        std::uint32_t count,
        const StuckCleanupParams& params,
        const ArtLeakOffsets& off,
        StuckGroupReport* outReports,
        std::size_t maxReports,
        std::size_t* outReportCount,
        DiagnosticGroupReport* outDiag = nullptr,
        std::size_t maxDiag = 0,
        std::size_t* outDiagCount = nullptr) noexcept;
}  // namespace aolf
