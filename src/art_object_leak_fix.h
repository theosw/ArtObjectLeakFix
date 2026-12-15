#pragma once

#include "common/matcher_utils.h"

#include <atomic>
#include <cstddef>
#include <cstdint>

namespace aolf
{
    struct ArtLeakConfig
    {
        bool enabled = true;
        bool detachOrphanFix = true;
        bool zombieMreCleanup = true;
        bool playerFadeNodeDedup = true;
        std::uint32_t duplicateThreshold = 4;
        std::uint32_t pruneIntervalFrames = 256;
    };

    // All offsets and vtable slots are dynamically verified/extracted from SkyrimSE.exe machine code.
    struct ArtLeakOffsets
    {
        // ModelReferenceEffect / ReferenceEffect / BSTempEffect
        std::uint32_t mreLifetime = 0x10;
        std::uint32_t mreAge = 0x20;
        std::uint32_t mreTarget = 0x38;
        std::uint32_t mreFinished = 0x40;
        std::uint32_t mreArtObject = 0xB8;
        std::uint32_t mreArtObject3D = 0xC8;
        std::uint32_t mreFlags = 0xD0;
        std::size_t mreGetTypeSlot = 0x2C;
        std::size_t mreDetachSlot = 0x3E;

        // NiRefObject / NiObject / NiObjectNET / NiAVObject / NiNode
        std::uint32_t niRefCount = 0x08;
        std::uint32_t niName = 0x10;
        std::uint32_t niParent = 0x30;
        std::size_t niDeleteThisSlot = 1;
        std::size_t niGetRttiSlot = 2;
        std::size_t niAsNodeSlot = 3;
        std::size_t niDetachChild2Slot = 0x38;
        std::size_t niDetachChildAt2Slot = 0x3A;
        std::uint32_t niChildrenData = 0x118;
        std::uint32_t niChildrenSize = 0x122;

        // ProcessLists
        std::uint32_t processListsData = 0x108;
        std::uint32_t processListsSize = 0x118;
        std::uint32_t processListsLock = 0x120;

        // PlayerCharacter
        std::size_t playerGet3D1Slot = 0x6F;
    };

    struct ArtLeakMatch
    {
        // Part 1: ModelReferenceEffect::DetachImpl orphan detachment fix
        bool detachFound = false;
        const char* detachFailReason = nullptr;
        std::uintptr_t mreVtableRva = 0;
        std::uintptr_t mreDetachImplRva = 0;

        // Part 2: ProcessLists zombie ModelReferenceEffect cleanup
        bool zombieFound = false;
        const char* zombieFailReason = nullptr;
        std::uintptr_t processListsPtrRva = 0;
        std::uintptr_t spinLockGuardCtorRva = 0;

        // Part 3: Main::Draw + Player skeleton BSFadeNode deduplication
        bool drawDedupFound = false;
        const char* drawDedupFailReason = nullptr;
        std::uintptr_t mainDrawRva = 0;
        std::uintptr_t mainDrawCallSiteRva = 0;
        bool usedMainDrawFallback = false;
        std::uintptr_t playerSingletonRva = 0;
        std::uintptr_t niRttiBSFadeNodeRva = 0;

        ArtLeakOffsets offsets{};
    };

    // Pure structural matcher: zero hardcoded RVAs, fails closed per subsystem.
    ArtLeakMatch FindAndVerifyArtLeakFix(const match::PeImageView& img);

    // Runtime lifecycle hooks (called from entry.cpp).
    bool InstallLoadTime(const match::PeImageView& img, const ArtLeakConfig& cfg);
    bool InstallDeferred(const ArtLeakConfig& cfg);
    void ArmPostLoadPrune() noexcept;
    void LogSummary(const char* phase);

    // Pure core helpers exposed directly for deterministic unit testing.
    using MreDetachFn_t = void (*)(void*);

    void ExecuteDetachOrphanFix(
        void* mre,
        MreDetachFn_t origDetach,
        const ArtLeakOffsets& off,
        std::atomic<std::uint64_t>* callsOut,
        std::atomic<std::uint64_t>* forcedOut) noexcept;

    std::uint64_t MarkDuplicateZombieMREs(
        void* const* entries,
        std::uint32_t count,
        std::uint32_t duplicateThreshold,
        const ArtLeakOffsets& off,
        bool logDetails);

    void PruneDuplicateFadeNodesRec(
        void* obj,
        int depth,
        std::uint32_t duplicateThreshold,
        const void* expectedFadeNodeRtti,
        const ArtLeakOffsets& off,
        std::uint64_t& prunedOut,
        bool logDetails);
}  // namespace aolf
