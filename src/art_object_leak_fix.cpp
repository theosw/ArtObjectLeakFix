#include "art_object_leak_fix.h"

#include "common/detour.h"
#include "common/ini.h"
#include "common/logger.h"

#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <limits>
#include <new>

namespace aolf
{
    namespace
    {
        using SpinLockGuardCtorFn_t = void* (*)(void** guardOut, void* spinLock);

        constexpr std::uint32_t kMreFlag_Ending = 4u;
        constexpr std::uint32_t kMreFlag_Finished = 8u;
        constexpr std::uint32_t kMinDuplicatesFloor = 4u;
        constexpr std::uint32_t kMinDuplicatesDefault = 16u;
        constexpr std::uint32_t kMinAgeSecondsFloor = 5u;
        constexpr std::uint32_t kMinAgeSecondsDefault = 30u;
        constexpr std::uint32_t kIntervalSecondsFloor = 5u;
        constexpr std::uint32_t kIntervalSecondsDefault = 30u;

        ArtLeakConfig g_cfg{};
        ArtLeakMatch g_match{};
        std::uintptr_t g_imageBase = 0;
        const skse::SKSETaskInterface* g_taskInterface = nullptr;

        bool g_discovered = false;
        bool g_detachInstalled = false;
        bool g_cleanupActive = false;
        PTP_TIMER g_cleanupTimer = nullptr;

        MreDetachFn_t g_origMreDetach = nullptr;

        std::atomic<bool> g_inGame{ false };
        std::atomic<bool> g_taskPending{ false };
        std::atomic<bool> g_diagnosticPending{ false };

        std::atomic<std::uint64_t> g_mreDetachCalls{ 0 };
        std::atomic<std::uint64_t> g_mreForceDetached{ 0 };
        std::atomic<std::uint64_t> g_stuckEffectsMarked{ 0 };
        std::atomic<std::uint64_t> g_cleanupPasses{ 0 };

        bool ReadGetRttiTarget(const match::PeImageView& img, std::uintptr_t fnRva, std::uintptr_t& outRttiRva) noexcept
        {
            outRttiRva = 0;
            if (!match::InRange(fnRva, img.text.rva, img.text.size)) return false;
            const std::size_t off = fnRva - img.text.rva;
            if (off + 8 > img.text.size) return false;
            const std::uint8_t* p = img.text.data + off;
            // lea rax, [rip + disp32]; ret
            if (p[0] != 0x48 || p[1] != 0x8D || p[2] != 0x05 || p[7] != 0xC3) return false;
            outRttiRva = match::DecodeRel32(fnRva + 7, p + 3);
            return outRttiRva != 0;
        }

        // Matches ModelReferenceEffect::DetachImpl body and extracts its runtime offsets directly from machine code.
        bool VerifyDetachImplBody(
            const match::PeImageView& img,
            std::uintptr_t fnRva,
            ArtLeakOffsets& off,
            const char*& failReason) noexcept
        {
            const pe::RuntimeFuncRange* rng = pe::FindRuntimeFunction(img.pdata, fnRva);
            if (!rng || rng->beginRva != fnRva) {
                failReason = "ModelReferenceEffect::DetachImpl not found in .pdata";
                return false;
            }
            const std::size_t len = rng->endRva - rng->beginRva;
            if (len < 0x80 || len > 0x300 || !match::InRange(fnRva, img.text.rva, img.text.size) ||
                (fnRva - img.text.rva) + len > img.text.size) {
                failReason = "ModelReferenceEffect::DetachImpl size out of bounds";
                return false;
            }
            const std::uint8_t* fn = img.text.data + (fnRva - img.text.rva);

            // Find:
            //   mov rdx, [base + art3dOff]         (48/49 8B [mod=10, reg=2, rm=b] disp32)
            //   test rdx, rdx                      (48 85 D2)
            //   je ...                             (74 ?? or 0F 84 ??)
            //   test byte ptr [base + flagsOff], 1 ([41]? F6 [mod=10, reg=0, rm=b] disp32 01)
            std::size_t artPos = match::kNotFound;
            std::uint8_t baseRm = 0;
            bool baseExt = false;
            std::uint32_t art3dOff = 0;
            std::uint32_t flagsOff = 0;

            for (std::size_t i = 0; i + 20 <= len; ++i) {
                if ((fn[i] != 0x48 && fn[i] != 0x49) || fn[i + 1] != 0x8B) continue;
                const std::uint8_t modrm = fn[i + 2];
                if (((modrm >> 6) & 3u) != 2u || ((modrm >> 3) & 7u) != 2u) continue;
                const std::uint8_t rm = modrm & 7u;
                if (rm == 4u) continue;
                const bool ext = (fn[i] == 0x49);
                const std::uint32_t candArt = match::ReadU32(fn + i + 3);
                if (candArt < 0x80 || candArt > 0x200) continue;

                if (fn[i + 7] != 0x48 || fn[i + 8] != 0x85 || fn[i + 9] != 0xD2) continue;

                std::size_t p = i + 10;
                if (fn[p] == 0x74) {
                    p += 2;
                } else if (p + 6 <= len && fn[p] == 0x0F && fn[p + 1] == 0x84) {
                    p += 6;
                } else {
                    continue;
                }

                if (ext) {
                    if (p + 8 > len || fn[p] != 0x41) continue;
                    ++p;
                }
                if (p + 7 > len || fn[p] != 0xF6) continue;
                const std::uint8_t fmodrm = fn[p + 1];
                if (fmodrm != static_cast<std::uint8_t>(0x80u | rm)) continue;
                if (fn[p + 6] != 0x01) continue;

                const std::uint32_t candFlags = match::ReadU32(fn + p + 2);
                if (candFlags <= candArt || candFlags > candArt + 0x20) continue;

                artPos = p + 7;
                baseRm = rm;
                baseExt = ext;
                art3dOff = candArt;
                flagsOff = candFlags;
                break;
            }

            if (artPos == match::kNotFound) {
                failReason = "ModelReferenceEffect::DetachImpl artObject3D check not found";
                return false;
            }

            // Within the next 0x40 bytes, verify the direct parent->DetachChild2(artObject3D) path:
            //   mov rcx, [rdx + parentOff]         (48 8B 4A imm8)
            //   test rcx, rcx                      (48 85 C9)
            //   je ...                             (74 ??)
            //   mov rax, [rcx]                     (48 8B 01)
            //   call [rax + detachChild2ByteOff]   (FF 90 disp32)
            std::size_t detachPos = match::kNotFound;
            std::uint32_t parentOff = 0;
            std::uint32_t detach2ByteOff = 0;
            const std::size_t searchEnd = std::min(len, artPos + 0x40);
            for (std::size_t i = artPos; i + 18 <= searchEnd; ++i) {
                if (fn[i] == 0x48 && fn[i + 1] == 0x8B && fn[i + 2] == 0x4A &&
                    fn[i + 4] == 0x48 && fn[i + 5] == 0x85 && fn[i + 6] == 0xC9 &&
                    fn[i + 7] == 0x74 &&
                    fn[i + 9] == 0x48 && fn[i + 10] == 0x8B && fn[i + 11] == 0x01 &&
                    fn[i + 12] == 0xFF && fn[i + 13] == 0x90) {
                    parentOff = fn[i + 3];
                    detach2ByteOff = match::ReadU32(fn + i + 14);
                    detachPos = i + 18;
                    break;
                }
            }
            if (detachPos == match::kNotFound || (detach2ByteOff & 7u) != 0 || detach2ByteOff < 0x100 || detach2ByteOff > 0x300) {
                failReason = "ModelReferenceEffect::DetachImpl parent->DetachChild2 path not found";
                return false;
            }

            // Within the next 0x40 bytes, verify the artObject3D release block:
            bool sawReload = false;
            std::uint32_t refCountOff = 0;
            std::uint32_t deleteThisByteOff = 0;
            const std::size_t relEnd = std::min(len, detachPos + 0x40);
            for (std::size_t i = detachPos; i + 7 <= relEnd; ++i) {
                const std::uint8_t expectRex = baseExt ? 0x49 : 0x48;
                if (!sawReload && fn[i] == expectRex && fn[i + 1] == 0x8B &&
                    fn[i + 2] == static_cast<std::uint8_t>(0x88u | baseRm) &&
                    match::ReadU32(fn + i + 3) == art3dOff) {
                    sawReload = true;
                }
                if (sawReload && refCountOff == 0 && i + 5 <= relEnd &&
                    fn[i] == 0xF0 && fn[i + 1] == 0x0F && fn[i + 2] == 0xC1 &&
                    ((fn[i + 3] & 0xC7u) == 0x41u)) {
                    refCountOff = fn[i + 4];
                }
                if (sawReload && refCountOff != 0 && deleteThisByteOff == 0 && i + 3 <= relEnd &&
                    fn[i] == 0xFF && fn[i + 1] == 0x50) {
                    deleteThisByteOff = fn[i + 2];
                    break;
                }
            }

            if (!sawReload || refCountOff == 0 || deleteThisByteOff == 0 || (deleteThisByteOff & 7u) != 0) {
                failReason = "ModelReferenceEffect::DetachImpl artObject3D release block not found";
                return false;
            }

            off.mreArtObject3D = art3dOff;
            off.mreFlags = flagsOff;
            off.niParent = parentOff;
            off.niDetachChild2Slot = detach2ByteOff / 8u;
            off.niRefCount = refCountOff;
            off.niDeleteThisSlot = deleteThisByteOff / 8u;
            return true;
        }

        // Recovers vanilla ModelReferenceEffect::DetachImpl when an earlier-loading DLL already hooked
        // vtable slot 0x3E, by scanning .pdata functions inside the window bounded by unhooked sibling slots.
        bool RecoverDetachImplFromSiblingWindow(
            const match::PeImageView& img,
            std::uintptr_t mreVtRva,
            std::uint64_t ptrBase,
            std::uintptr_t& outDetachRva,
            ArtLeakOffsets& outOff,
            const char*& failReason) noexcept
        {
            static constexpr std::size_t kSiblingSlots[] = { 0x28, 0x2C, 0x2D, 0x2E, 0x36, 0x3B };
            std::uintptr_t winLo = (std::numeric_limits<std::uintptr_t>::max)();
            std::uintptr_t winHi = 0;
            int validSibs = 0;

            for (const std::size_t slot : kSiblingSlots) {
                const std::uintptr_t rva = match::ReadVtableSlotRva(img, mreVtRva, slot, ptrBase);
                if (!match::InRange(rva, img.text.rva, img.text.size)) continue;
                winLo = std::min(winLo, rva);
                winHi = std::max(winHi, rva);
                ++validSibs;
            }

            if (validSibs < 2 || winLo >= winHi || (winHi - winLo) > 0x10000u) {
                failReason = "ModelReferenceEffect sibling window could not be bounded";
                return false;
            }

            const std::uintptr_t textEnd = img.text.rva + img.text.size;
            winLo = (winLo > img.text.rva + 0x1000u) ? (winLo - 0x1000u) : img.text.rva;
            winHi = (winHi + 0x1000u < textEnd) ? (winHi + 0x1000u) : textEnd;

            int hits = 0;
            std::uintptr_t bestRva = 0;
            ArtLeakOffsets bestOff{};

            auto it = std::lower_bound(
                img.pdata.begin(), img.pdata.end(), winLo,
                [](const pe::RuntimeFuncRange& r, std::uintptr_t val) { return r.beginRva < val; });

            for (; it != img.pdata.end() && it->beginRva <= winHi; ++it) {
                ArtLeakOffsets candOff = outOff;
                const char* ignoredReason = nullptr;
                if (VerifyDetachImplBody(img, it->beginRva, candOff, ignoredReason)) {
                    bestRva = it->beginRva;
                    bestOff = candOff;
                    ++hits;
                }
            }

            if (hits == 0) {
                failReason = "ModelReferenceEffect::DetachImpl not found in sibling window";
                return false;
            }
            if (hits > 1) {
                failReason = "ModelReferenceEffect::DetachImpl sibling window match ambiguous";
                return false;
            }

            outDetachRva = bestRva;
            outOff = bestOff;
            return true;
        }

        // Verifies the 31-byte ReferenceEffect::IsFinished leaf and extracts finished, lifetime, age offsets.
        //   cmp byte ptr [rcx + finOff], 0     (80 79 fin8 00)
        //   jne ret_true                       (75 disp8)
        //   movss xmm1, [rcx + lifeOff]        (F3 0F 10 49 life8)
        //   xorps xmm0, xmm0                   (0F 57 C0)
        //   comiss xmm1, xmm0                  (0F 2F C8)
        //   jb ret_false                       (72 disp8)
        //   comiss xmm1, [rcx + ageOff]        (0F 2F 49 age8)
        //   jb ret_true                        (72 disp8)
        //   xor al, al; ret                    (32 C0 C3)
        //   mov al, 1; ret                     (B0 01 C3)
        bool VerifyIsFinishedLeaf(
            const match::PeImageView& img,
            std::uintptr_t fnRva,
            std::uint32_t& outFinishedOff,
            std::uint32_t& outLifetimeOff,
            std::uint32_t& outAgeOff) noexcept
        {
            // ReferenceEffect::IsFinished is an x64 leaf function (no stack frame), so MSVC omits a .pdata entry.
            if (!match::InRange(fnRva, img.text.rva, img.text.size)) return false;
            const std::size_t rem = img.text.size - (fnRva - img.text.rva);
            if (rem < 0x1F) return false;
            const std::size_t len = std::min<std::size_t>(rem, 0x38);
            const std::uint8_t* p = img.text.data + (fnRva - img.text.rva);

            if (p[0] != 0x80 || p[1] != 0x79 || p[3] != 0x00 || p[4] != 0x75) return false;
            const std::uint32_t finOff = p[2];
            const std::size_t jneTarget = 6u + static_cast<std::size_t>(static_cast<std::int8_t>(p[5]));

            if (p[6] != 0xF3 || p[7] != 0x0F || p[8] != 0x10 || p[9] != 0x49) return false;
            const std::uint32_t lifeOff = p[10];

            if (p[11] != 0x0F || p[12] != 0x57 || p[13] != 0xC0) return false;
            if (p[14] != 0x0F || p[15] != 0x2F || p[16] != 0xC8) return false;
            if (p[17] != 0x72) return false;
            const std::size_t jbFalseTarget = 19u + static_cast<std::size_t>(static_cast<std::int8_t>(p[18]));

            if (p[19] != 0x0F || p[20] != 0x2F || p[21] != 0x49) return false;
            const std::uint32_t ageOff = p[22];

            if (p[23] != 0x72) return false;
            const std::size_t jbTrueTarget = 25u + static_cast<std::size_t>(static_cast<std::int8_t>(p[24]));

            auto isRetFalse = [&](std::size_t off) -> bool {
                return off + 3 <= len && p[off] == 0x32 && p[off + 1] == 0xC0 && p[off + 2] == 0xC3;
            };
            auto isRetTrue = [&](std::size_t off) -> bool {
                return off + 3 <= len && p[off] == 0xB0 && p[off + 1] == 0x01 && p[off + 2] == 0xC3;
            };

            if (!isRetFalse(25u) || !isRetFalse(jbFalseTarget)) return false;
            if (!isRetTrue(jneTarget) || !isRetTrue(jbTrueTarget)) return false;
            if (lifeOff < 0x08u || lifeOff >= ageOff || ageOff >= finOff || finOff > 0x80u) return false;

            outFinishedOff = finOff;
            outLifetimeOff = lifeOff;
            outAgeOff = ageOff;
            return true;
        }

        // Extracts and cross-checks all ModelReferenceEffect offsets needed by Part 2 independently of Part 1,
        // from ModelReferenceEffect::Update (vt[0x28]), ReferenceEffect::IsFinished, and ModelReferenceEffect::Init (vt[0x36]).
        bool VerifyMreCleanupMetadata(
            const match::PeImageView& img,
            std::uintptr_t mreVtRva,
            std::uint64_t ptrBase,
            ArtLeakOffsets& off,
            std::uintptr_t& outIsFinishedRva,
            const char*& failReason) noexcept
        {
            outIsFinishedRva = 0;

            // 1. Inspect ModelReferenceEffect::Update (vt[0x28]).
            const std::uintptr_t updRva = match::ReadVtableSlotRva(img, mreVtRva, 0x28, ptrBase);
            const pe::RuntimeFuncRange* urng = pe::FindRuntimeFunction(img.pdata, updRva);
            if (!urng || urng->beginRva != updRva) {
                failReason = "ModelReferenceEffect::Update not found in .pdata";
                return false;
            }
            const std::size_t ulen = urng->endRva - urng->beginRva;
            if (ulen < 0x100 || ulen > 0x600 || !match::InRange(updRva, img.text.rva, img.text.size) ||
                (updRva - img.text.rva) + ulen > img.text.size) {
                failReason = "ModelReferenceEffect::Update out of bounds";
                return false;
            }
            const std::uint8_t* updFn = img.text.data + (updRva - img.text.rva);

            // 1a. Extract `target` offset and LookupREFRByHandle callee from prologue:
            //     add rcx, targetOff (48 83 C1 imm8) -> lea rdx, [...] (48 8D ...) -> call LookupREFRByHandle (E8 ...)
            std::uint32_t targetOff = 0;
            std::uintptr_t lookupRefrRva = 0;
            int targetHits = 0;
            const std::size_t proLim = std::min<std::size_t>(ulen, 0x60);
            for (std::size_t i = 0; i + 12 <= proLim; ++i) {
                if (updFn[i] != 0x48 || updFn[i + 1] != 0x83 || updFn[i + 2] != 0xC1) continue;
                const std::uint32_t candTarget = updFn[i + 3];
                if (candTarget < 0x20 || candTarget > 0x60) continue;

                // Find `lea rdx, ...` then `call rel32` within next 12 bytes.
                for (std::size_t j = i + 4; j + 8 <= std::min(ulen, i + 14); ++j) {
                    if (updFn[j] == 0x48 && updFn[j + 1] == 0x8D && ((updFn[j + 2] & 0x38u) == 0x10u)) {
                        for (std::size_t k = j + 3; k + 5 <= std::min(ulen, j + 10); ++k) {
                            if (updFn[k] == 0xE8) {
                                targetOff = candTarget;
                                lookupRefrRva = match::DecodeRel32(updRva + k + 5, updFn + k + 1);
                                ++targetHits;
                                break;
                            }
                        }
                        break;
                    }
                }
            }
            if (targetHits != 1 || lookupRefrRva == 0) {
                failReason = "ModelReferenceEffect::Update target handle lookup not uniquely matched";
                return false;
            }

            // 1b. Find the unique IsFinished + controller==null -> finished=al sequence:
            //     mov rcx, thisReg                 (48/49 8B [C8..CF])
            //     call IsFinished                  (E8 disp32)
            //     test al, al                      (84 C0)
            //     jne +7                           (75 07)
            //     cmp qword ptr [this + ctrl], 0   (48/49 83 [78|rm] ctrl8 00)
            //     jne +2                           (75 02)
            //     mov al, 1                        (B0 01)
            //     mov byte ptr [this + fin], al    ([41]? 88 [40|rm] fin8)
            int isFinHits = 0;
            std::uintptr_t matchedIsFinRva = 0;
            std::uint8_t updThisRm = 0;
            bool updThisExt = false;
            std::uint32_t ctrlOff = 0;
            std::uint32_t updFinOff = 0;
            std::size_t afterFinStorePos = 0;

            for (std::size_t i = 0; i + 25 <= ulen; ++i) {
                if ((updFn[i] != 0x48 && updFn[i] != 0x49) || updFn[i + 1] != 0x8B) continue;
                if ((updFn[i + 2] & 0xF8u) != 0xC8u) continue;
                const std::uint8_t rm = updFn[i + 2] & 7u;
                if (rm == 4u) continue;
                const bool ext = (updFn[i] == 0x49);

                if (updFn[i + 3] != 0xE8) continue;
                if (updFn[i + 8] != 0x84 || updFn[i + 9] != 0xC0) continue;
                if (updFn[i + 10] != 0x75 || updFn[i + 11] != 0x07) continue;

                const std::uint8_t cmpRex = ext ? 0x49 : 0x48;
                if (updFn[i + 12] != cmpRex || updFn[i + 13] != 0x83 ||
                    updFn[i + 14] != static_cast<std::uint8_t>(0x78u | rm) || updFn[i + 16] != 0x00) {
                    continue;
                }
                const std::uint32_t candCtrl = updFn[i + 15];
                if (updFn[i + 17] != 0x75 || updFn[i + 18] != 0x02) continue;
                if (updFn[i + 19] != 0xB0 || updFn[i + 20] != 0x01) continue;

                std::size_t s = i + 21;
                if (ext) {
                    if (s + 4 > ulen || updFn[s] != 0x41) continue;
                    ++s;
                }
                if (s + 3 > ulen || updFn[s] != 0x88 ||
                    updFn[s + 1] != static_cast<std::uint8_t>(0x40u | rm)) {
                    continue;
                }
                const std::uint32_t candFin = updFn[s + 2];
                const std::uintptr_t candIsFin = match::DecodeRel32(updRva + i + 8, updFn + i + 4);

                matchedIsFinRva = candIsFin;
                updThisRm = rm;
                updThisExt = ext;
                ctrlOff = candCtrl;
                updFinOff = candFin;
                afterFinStorePos = s + 3;
                ++isFinHits;
            }

            if (isFinHits != 1) {
                failReason = "ModelReferenceEffect::Update IsFinished/controller sequence not uniquely matched";
                return false;
            }

            std::uint32_t leafFinOff = 0;
            std::uint32_t lifeOff = 0;
            std::uint32_t ageOff = 0;
            if (!VerifyIsFinishedLeaf(img, matchedIsFinRva, leafFinOff, lifeOff, ageOff)) {
                failReason = "ReferenceEffect::IsFinished leaf verification failed";
                return false;
            }
            if (leafFinOff != updFinOff || ctrlOff <= ageOff || ctrlOff >= targetOff || targetOff >= updFinOff) {
                failReason = "ModelReferenceEffect::Update/IsFinished offset ordering invariant failed";
                return false;
            }

            // 1c. Immediately after `finished = al` (within 24 bytes), extract `artObject3D` from
            //     `cmp qword ptr [this + art3dOff32], 0` (48/49 83 [B8|rm] disp32 00).
            std::uint32_t art3dOff = 0;
            const std::uint8_t thisRex = updThisExt ? 0x49 : 0x48;
            const std::size_t artScanEnd = std::min(ulen, afterFinStorePos + 24);
            for (std::size_t i = afterFinStorePos; i + 8 <= artScanEnd; ++i) {
                if (updFn[i] == thisRex && updFn[i + 1] == 0x83 &&
                    updFn[i + 2] == static_cast<std::uint8_t>(0xB8u | updThisRm) &&
                    updFn[i + 7] == 0x00) {
                    const std::uint32_t cand = match::ReadU32(updFn + i + 3);
                    if (cand >= 0x80 && cand <= 0x200) {
                        art3dOff = cand;
                        break;
                    }
                }
            }
            if (art3dOff == 0) {
                failReason = "ModelReferenceEffect::Update artObject3D check not found";
                return false;
            }

            // 1d. Extract `flags` from unique `mov ecx, [this + flagsOff32]; ...; shr eax, 2; test al, 1`.
            std::uint32_t flagsOff = 0;
            int flagsHits = 0;
            static constexpr std::uint8_t kShr2Test1[5] = { 0xC1, 0xE8, 0x02, 0xA8, 0x01 };
            for (std::size_t i = afterFinStorePos; i + 12 <= ulen; ++i) {
                std::size_t p = i;
                if (updThisExt) {
                    if (updFn[p] != 0x41) continue;
                    ++p;
                }
                if (p + 6 > ulen || updFn[p] != 0x8B ||
                    updFn[p + 1] != static_cast<std::uint8_t>(0x88u | updThisRm)) {
                    continue;
                }
                const std::uint32_t candFlags = match::ReadU32(updFn + p + 2);
                if (candFlags <= art3dOff || candFlags > art3dOff + 0x20) continue;
                if (match::FindBytes(updFn, ulen, p + 6, std::min(ulen, p + 16), kShr2Test1, sizeof(kShr2Test1)) !=
                    match::kNotFound) {
                    flagsOff = candFlags;
                    ++flagsHits;
                }
            }
            if (flagsHits != 1) {
                failReason = "ModelReferenceEffect::Update flags check not uniquely matched";
                return false;
            }

            // 2. Inspect ModelReferenceEffect::Init (vt[0x36]) to cross-check target/flags/finished/age
            //    and uniquely extract artObject (+0xB8) and hitEffectArtData (+0xC0).
            const std::uintptr_t initRva = match::ReadVtableSlotRva(img, mreVtRva, 0x36, ptrBase);
            const pe::RuntimeFuncRange* irng = pe::FindRuntimeFunction(img.pdata, initRva);
            if (!irng || irng->beginRva != initRva) {
                failReason = "ModelReferenceEffect::Init not found in .pdata";
                return false;
            }
            const std::size_t ilen = irng->endRva - irng->beginRva;
            if (ilen < 0x80 || ilen > 0x280 || !match::InRange(initRva, img.text.rva, img.text.size) ||
                (initRva - img.text.rva) + ilen > img.text.size) {
                failReason = "ModelReferenceEffect::Init out of bounds";
                return false;
            }
            const std::uint8_t* initFn = img.text.data + (initRva - img.text.rva);

            // Identify Init's `this` register from exact `movss [this + ageOff], xmm0`.
            std::uint8_t initThisRm = 0xFF;
            int ageStoreHits = 0;
            for (std::size_t i = 0; i + 5 <= ilen; ++i) {
                if (initFn[i] == 0xF3 && initFn[i + 1] == 0x0F && initFn[i + 2] == 0x11 &&
                    ((initFn[i + 3] & 0xF8u) == 0x40u) && initFn[i + 4] == ageOff) {
                    const std::uint8_t rm = initFn[i + 3] & 7u;
                    if (rm != 4u) {
                        initThisRm = rm;
                        ++ageStoreHits;
                    }
                }
            }
            if (ageStoreHits != 1) {
                failReason = "ModelReferenceEffect::Init age store mismatch";
                return false;
            }

            // Cross-check finished store, target->LookupREFRByHandle call, and flags |= 2 in Init.
            bool sawInitFinished = false;
            bool sawInitTargetLookup = false;
            bool sawInitFlagsOr2 = false;
            for (std::size_t i = 0; i + 7 <= ilen; ++i) {
                if (!sawInitFinished && initFn[i] == 0x88 &&
                    initFn[i + 1] == static_cast<std::uint8_t>(0x40u | initThisRm) &&
                    initFn[i + 2] == updFinOff) {
                    sawInitFinished = true;
                }
                if (!sawInitTargetLookup && initFn[i] == 0x48 && initFn[i + 1] == 0x8D &&
                    initFn[i + 2] == static_cast<std::uint8_t>(0x48u | initThisRm) &&
                    initFn[i + 3] == targetOff) {
                    for (std::size_t k = i + 4; k + 5 <= std::min(ilen, i + 16); ++k) {
                        if (initFn[k] == 0xE8 &&
                            match::DecodeRel32(initRva + k + 5, initFn + k + 1) == lookupRefrRva) {
                            sawInitTargetLookup = true;
                            break;
                        }
                    }
                }
                if (!sawInitFlagsOr2 && initFn[i] == 0x83 &&
                    initFn[i + 1] == static_cast<std::uint8_t>(0x88u | initThisRm) &&
                    match::ReadU32(initFn + i + 2) == flagsOff && initFn[i + 6] == 0x02) {
                    sawInitFlagsOr2 = true;
                }
            }
            if (!sawInitFinished || !sawInitTargetLookup || !sawInitFlagsOr2) {
                failReason = "ModelReferenceEffect::Init cross-checks with Update failed";
                return false;
            }

            // Extract `artObject` and `hitEffectArtData` from exact sequence:
            //   mov rdx, [this + artObjOff32]     (48 8B [90|rm] disp32)
            //   test rdx, rdx                     (48 85 D2)
            //   je ...                            (74 ?? or 0F 84 ??)
            //   lea reg, [this + artDataOff32]    (48 8D [80..BF, rm=rm] disp32)
            int artPairHits = 0;
            std::uint32_t artObjOff = 0;
            std::uint32_t artDataOff = 0;
            for (std::size_t i = 0; i + 19 <= ilen; ++i) {
                if (initFn[i] != 0x48 || initFn[i + 1] != 0x8B ||
                    initFn[i + 2] != static_cast<std::uint8_t>(0x90u | initThisRm)) {
                    continue;
                }
                if (initFn[i + 7] != 0x48 || initFn[i + 8] != 0x85 || initFn[i + 9] != 0xD2) continue;
                std::size_t p = i + 10;
                if (initFn[p] == 0x74) {
                    p += 2;
                } else if (p + 6 <= ilen && initFn[p] == 0x0F && initFn[p + 1] == 0x84) {
                    p += 6;
                } else {
                    continue;
                }
                if (p + 7 > ilen || initFn[p] != 0x48 || initFn[p + 1] != 0x8D) continue;
                if ((initFn[p + 2] & 0xC7u) != static_cast<std::uint8_t>(0x80u | initThisRm)) continue;

                artObjOff = match::ReadU32(initFn + i + 3);
                artDataOff = match::ReadU32(initFn + p + 3);
                ++artPairHits;
            }

            if (artPairHits != 1 || artDataOff != artObjOff + 0x08u || artObjOff + 0x10u != art3dOff) {
                failReason = "ModelReferenceEffect::Init artObject/artData cross-check failed";
                return false;
            }

            off.mreLifetime = lifeOff;
            off.mreAge = ageOff;
            off.mreController = ctrlOff;
            off.mreTarget = targetOff;
            off.mreFinished = updFinOff;
            off.mreArtObject = artObjOff;
            off.mreHitEffectArtData = artDataOff;
            off.mreArtObject3D = art3dOff;
            off.mreFlags = flagsOff;
            outIsFinishedRva = matchedIsFinRva;
            return true;
        }

        // Verifies BSSpinLockGuard::ctor:
        //   - stores lock pointer into guard: `mov qword ptr [rcx], rdx` (48 89 11) near start
        //   - contains `lfence` (0F AE E8), `lock cmpxchg` (F0 [40..4F]? 0F B1), and `pause` (F3 90).
        bool IsSpinLockGuardCtor(const match::PeImageView& img, std::uintptr_t fnRva) noexcept
        {
            const pe::RuntimeFuncRange* rng = pe::FindRuntimeFunction(img.pdata, fnRva);
            if (!rng || rng->beginRva != fnRva) return false;
            const std::size_t len = rng->endRva - rng->beginRva;
            if (len < 0x40 || len > 0x200 || !match::InRange(fnRva, img.text.rva, img.text.size) ||
                (fnRva - img.text.rva) + len > img.text.size) {
                return false;
            }
            const std::uint8_t* fn = img.text.data + (fnRva - img.text.rva);

            static constexpr std::uint8_t kStoreGuard[3] = { 0x48, 0x89, 0x11 };
            if (match::FindBytes(fn, len, 0, std::min<std::size_t>(len, 0x28), kStoreGuard, sizeof(kStoreGuard)) ==
                match::kNotFound) {
                return false;
            }

            static constexpr std::uint8_t kLfence[3] = { 0x0F, 0xAE, 0xE8 };
            if (match::FindBytes(fn, len, 0, len, kLfence, sizeof(kLfence)) == match::kNotFound) {
                return false;
            }

            bool hasLockCmpxchg = false;
            for (std::size_t i = 0; i + 3 <= len; ++i) {
                if (fn[i] != 0xF0) continue;
                if (fn[i + 1] == 0x0F && fn[i + 2] == 0xB1) {
                    hasLockCmpxchg = true;
                    break;
                }
                if (i + 4 <= len && (fn[i + 1] & 0xF0u) == 0x40u && fn[i + 2] == 0x0F && fn[i + 3] == 0xB1) {
                    hasLockCmpxchg = true;
                    break;
                }
            }
            static constexpr std::uint8_t kPause[2] = { 0xF3, 0x90 };
            return hasLockCmpxchg &&
                   match::FindBytes(fn, len, 0, len, kPause, sizeof(kPause)) != match::kNotFound;
        }

        // Resolves ProcessLists singleton, magicEffects array offsets, magicEffectsLock offset,
        // and BSSpinLockGuard::ctor via ReferenceEffect::GetRTTI -> NiRTTI_ReferenceEffect RIP refs.
        bool FindProcessListsAndLock(
            const match::PeImageView& img,
            ArtLeakMatch& out,
            ArtLeakOffsets& outOff)
        {
            std::uint64_t ptrBase = 0;
            const std::uintptr_t refVt = match::FindVtableByRtti(img, "ReferenceEffect", &ptrBase);
            if (refVt == 0) {
                out.cleanupFailReason = "ReferenceEffect vtable not found via RTTI";
                return false;
            }
            const std::uintptr_t refGetRtti = match::ReadVtableSlotRva(img, refVt, 2, ptrBase);
            std::uintptr_t refNiRttiRva = 0;
            if (!ReadGetRttiTarget(img, refGetRtti, refNiRttiRva)) {
                out.cleanupFailReason = "ReferenceEffect::GetRTTI did not resolve NiRTTI global";
                return false;
            }

            const auto refs = match::FindRipRefs(img.text.data, img.text.rva, img.text.size, refNiRttiRva);
            int matches = 0;
            bool conflict = false;
            std::uintptr_t bestPlPtr = 0;
            std::uintptr_t bestGuardCtor = 0;
            std::uint32_t bestDataOff = 0;
            std::uint32_t bestSizeOff = 0;
            std::uint32_t bestLockOff = 0;

            for (const std::uintptr_t refOpRva : refs) {
                const pe::RuntimeFuncRange* rng = pe::FindRuntimeFunction(img.pdata, refOpRva);
                if (!rng) continue;
                const std::size_t flen = rng->endRva - rng->beginRva;
                if (flen < 0x80 || flen > 0x240) continue;
                if (!match::InRange(rng->beginRva, img.text.rva, img.text.size) ||
                    (rng->beginRva - img.text.rva) + flen > img.text.size) {
                    continue;
                }
                const std::uint8_t* fn = img.text.data + (rng->beginRva - img.text.rva);
                const std::size_t rttiPos = refOpRva - rng->beginRva;

                for (std::size_t callOff = 0; callOff + 5 <= rttiPos; ++callOff) {
                    if (fn[callOff] != 0xE8) continue;
                    const std::uintptr_t callSiteRva = rng->beginRva + callOff;
                    const std::uintptr_t calleeRva = match::DecodeRel32(callSiteRva + 5, fn + callOff + 1);
                    if (!IsSpinLockGuardCtor(img, calleeRva)) continue;

                    std::size_t leaLockPos = match::kNotFound;
                    std::uint8_t baseRm = 0;
                    bool baseExt = false;
                    std::uint32_t lockOff = 0;
                    const std::size_t lbStart = (callOff > 24) ? (callOff - 24) : 0;
                    for (std::size_t j = lbStart; j + 7 <= callOff; ++j) {
                        if ((fn[j] != 0x48 && fn[j] != 0x49) || fn[j + 1] != 0x8D) continue;
                        const std::uint8_t modrm = fn[j + 2];
                        if (((modrm >> 6) & 3u) != 2u || ((modrm >> 3) & 7u) != 2u) continue;
                        const std::uint8_t rm = modrm & 7u;
                        if (rm == 4u) continue;
                        const std::uint32_t candLock = match::ReadU32(fn + j + 3);
                        if (candLock >= 0x80 && candLock <= 0x300) {
                            leaLockPos = j;
                            baseRm = rm;
                            baseExt = (fn[j] == 0x49);
                            lockOff = candLock;
                            break;
                        }
                    }
                    if (leaLockPos == match::kNotFound) continue;

                    std::uintptr_t plPtrRva = 0;
                    const std::size_t plStart = (leaLockPos > 16) ? (leaLockPos - 16) : 0;
                    const std::uint8_t wantRex = baseExt ? 0x4C : 0x48;
                    const std::uint8_t wantModRm = static_cast<std::uint8_t>((baseRm << 3) | 0x05u);
                    for (std::size_t j = plStart; j + 7 <= leaLockPos; ++j) {
                        if (fn[j] == wantRex && fn[j + 1] == 0x8B && fn[j + 2] == wantModRm) {
                            plPtrRva = match::DecodeRel32(rng->beginRva + j + 7, fn + j + 3);
                            break;
                        }
                    }
                    if (plPtrRva == 0) continue;

                    const std::uint32_t expectSizeOff = lockOff - 0x08u;
                    const std::uint32_t expectDataOff = lockOff - 0x18u;
                    bool sawSize = false;
                    bool sawData = false;
                    for (std::size_t j = callOff + 5; j + 6 <= rttiPos; ++j) {
                        if (!sawSize) {
                            if (!baseExt && fn[j] == 0x8B &&
                                ((fn[j + 1] & 0xC7u) == static_cast<std::uint8_t>(0x80u | baseRm)) &&
                                match::ReadU32(fn + j + 2) == expectSizeOff) {
                                sawSize = true;
                            } else if (baseExt && (fn[j] == 0x41 || fn[j] == 0x45) && j + 7 <= rttiPos &&
                                       fn[j + 1] == 0x8B &&
                                       ((fn[j + 2] & 0xC7u) == static_cast<std::uint8_t>(0x80u | baseRm)) &&
                                       match::ReadU32(fn + j + 3) == expectSizeOff) {
                                sawSize = true;
                            }
                        }
                        if (!sawData && j + 7 <= rttiPos) {
                            const bool rexOk = baseExt ? (fn[j] == 0x49 || fn[j] == 0x4D)
                                                       : (fn[j] == 0x48 || fn[j] == 0x4C);
                            if (rexOk && fn[j + 1] == 0x8B &&
                                ((fn[j + 2] & 0xC7u) == static_cast<std::uint8_t>(0x80u | baseRm)) &&
                                match::ReadU32(fn + j + 3) == expectDataOff) {
                                sawData = true;
                            }
                        }
                    }
                    if (!sawSize || !sawData) continue;

                    if (matches == 0) {
                        bestPlPtr = plPtrRva;
                        bestGuardCtor = calleeRva;
                        bestDataOff = expectDataOff;
                        bestSizeOff = expectSizeOff;
                        bestLockOff = lockOff;
                    } else if (bestPlPtr != plPtrRva || bestGuardCtor != calleeRva ||
                               bestDataOff != expectDataOff || bestSizeOff != expectSizeOff ||
                               bestLockOff != lockOff) {
                        conflict = true;
                    }
                    ++matches;
                    break;
                }
            }

            if (matches == 0 || conflict) {
                out.cleanupFailReason = conflict
                    ? "ProcessLists magicEffects/lock match ambiguous (conflicting candidates)"
                    : "ProcessLists magicEffects/lock function not found";
                return false;
            }

            out.processListsPtrRva = bestPlPtr;
            out.spinLockGuardCtorRva = bestGuardCtor;
            outOff.processListsData = bestDataOff;
            outOff.processListsSize = bestSizeOff;
            outOff.processListsLock = bestLockOff;
            return true;
        }

        void Hook_MreDetachImpl(void* mre)
        {
            ExecuteDetachOrphanFix(mre, g_origMreDetach, g_match.offsets, &g_mreDetachCalls, &g_mreForceDetached, true);
        }

        void UnlockBSSpinLock(volatile LONG* lock) noexcept
        {
            _mm_lfence();
            const DWORD tid = GetCurrentThreadId();
            if (lock[0] == static_cast<LONG>(tid)) {
                if (lock[1] == 1) {
                    lock[0] = 0;
                    _mm_mfence();
                    InterlockedCompareExchange(&lock[1], 0, 1);
                } else {
                    InterlockedDecrement(&lock[1]);
                }
            }
        }

        bool IsStuckOwnedCandidate(
            const void* eff,
            const StuckCleanupParams& params,
            const ArtLeakOffsets& off,
            std::uint32_t& outTarget,
            const void*& outArtObj,
            float& outAge) noexcept
        {
            if (!eff) return false;
            const void* vt = *reinterpret_cast<const void* const*>(eff);
            if (vt != params.mreVtable) return false;

            const auto* eb = reinterpret_cast<const std::uint8_t*>(eff);
            if (eb[off.mreFinished] != 0) return false;
            const std::uint32_t flags = *reinterpret_cast<const std::uint32_t*>(eb + off.mreFlags);
            if ((flags & (kMreFlag_Ending | kMreFlag_Finished)) != 0) return false;

            const void* ctrl = *reinterpret_cast<const void* const*>(eb + off.mreController);
            if (!ctrl) return false;
            const void* ctrlVt = *reinterpret_cast<const void* const*>(ctrl);
            if (ctrlVt != params.ownedControllerVtable && ctrlVt != params.ownedCameraControllerVtable) {
                return false;
            }

            const float lifetime = *reinterpret_cast<const float*>(eb + off.mreLifetime);
            if (!(lifetime < 0.0f)) return false;

            const float age = *reinterpret_cast<const float*>(eb + off.mreAge);
            if (!(age >= params.minAgeSeconds)) return false;

            const void* art = *reinterpret_cast<const void* const*>(eb + off.mreArtObject);
            if (!art) return false;

            outTarget = *reinterpret_cast<const std::uint32_t*>(eb + off.mreTarget);
            outArtObj = art;
            outAge = age;
            return true;
        }

        void RunStuckEffectCleanupPass()
        {
            if (!g_cleanupActive || g_imageBase == 0) return;

            auto* pl = *reinterpret_cast<std::uint8_t* const*>(g_imageBase + g_match.processListsPtrRva);
            if (!pl) return;

            g_cleanupPasses.fetch_add(1, std::memory_order_relaxed);

            StuckCleanupParams params{};
            params.mreVtable = reinterpret_cast<const void*>(g_imageBase + g_match.mreVtableRva);
            params.ownedControllerVtable = reinterpret_cast<const void*>(g_imageBase + g_match.ownedControllerVtableRva);
            params.ownedCameraControllerVtable =
                reinterpret_cast<const void*>(g_imageBase + g_match.ownedCameraControllerVtableRva);
            params.minDuplicates = g_cfg.minDuplicates;
            params.minAgeSeconds = static_cast<float>(g_cfg.minAgeSeconds);
            params.dryRun = g_cfg.dryRun;

            constexpr std::size_t kMaxReports = 32;
            constexpr std::size_t kMaxDiag = 16;
            StuckGroupReport reports[kMaxReports]{};
            std::size_t reportCount = 0;
            DiagnosticGroupReport diagReports[kMaxDiag]{};
            std::size_t diagCount = 0;
            const bool wantDiag = g_diagnosticPending.exchange(false, std::memory_order_acq_rel);

            auto* lock = reinterpret_cast<volatile LONG*>(pl + g_match.offsets.processListsLock);
            auto guardCtor = reinterpret_cast<SpinLockGuardCtorFn_t>(g_imageBase + g_match.spinLockGuardCtorRva);

            std::uint64_t marked = 0;
            {
                void* guardSlot = nullptr;
                guardCtor(&guardSlot, const_cast<LONG*>(lock));

                auto* const* arr = *reinterpret_cast<void* const* const*>(pl + g_match.offsets.processListsData);
                const std::uint32_t sz = *reinterpret_cast<const std::uint32_t*>(pl + g_match.offsets.processListsSize);

                if (arr && sz >= params.minDuplicates && sz < 131072u) {
                    marked = MarkStuckOwnedMREs(
                        arr, sz, params, g_match.offsets,
                        reports, kMaxReports, &reportCount,
                        wantDiag ? diagReports : nullptr, wantDiag ? kMaxDiag : 0, wantDiag ? &diagCount : nullptr);
                }

                UnlockBSSpinLock(lock);
            }

            // All logging happens strictly AFTER releasing ProcessLists::magicEffectsLock.
            if (marked > 0 && !params.dryRun) {
                g_stuckEffectsMarked.fetch_add(marked, std::memory_order_relaxed);
            }
            for (std::size_t i = 0; i < reportCount; ++i) {
                const auto& r = reports[i];
                Log("[ArtObjectLeakFix] %s %u stuck OwnedController ModelReferenceEffects (target=0x%X art=%p, kept youngest 1 of %u, age=%.1f..%.1fs)",
                    params.dryRun ? "[DryRun] would mark" : "marked",
                    r.markedCount, r.target, r.artObj, r.matchedCount, r.youngestAge, r.oldestAge);
            }
            if (wantDiag) {
                for (std::size_t i = 0; i < diagCount; ++i) {
                    const auto& d = diagReports[i];
                    const std::uintptr_t ctrlRva =
                        (reinterpret_cast<std::uintptr_t>(d.sampleCtrlVtable) >= g_imageBase)
                            ? (reinterpret_cast<std::uintptr_t>(d.sampleCtrlVtable) - g_imageBase)
                            : 0;
                    Log("[ArtObjectLeakFix] [diag] active MRE group: target=0x%X art=%p total=%u owned=%u infLife=%u ageOk=%u sampleCtrlVt=+0x%llX sampleLife=%.2f age=%.1f..%.1fs flags=0x%X",
                        d.target, d.artObj, d.totalActiveCount, d.ownedCtrlCount,
                        d.infiniteLifetimeCount, d.ageQualifiedCount,
                        static_cast<unsigned long long>(ctrlRva),
                        d.sampleLifetime, d.minAge, d.maxAge, d.sampleFlags);
                }
            }
        }

        class CleanupTaskDelegate final : public skse::TaskDelegate
        {
        public:
            void Run() override
            {
                g_taskPending.store(false, std::memory_order_release);
                if (!g_inGame.load(std::memory_order_acquire)) return;
                RunStuckEffectCleanupPass();
            }

            void Dispose() override
            {
                delete this;
            }
        };

        void QueueCleanupTask() noexcept
        {
            if (!g_cleanupActive || !g_taskInterface || !g_taskInterface->AddTask) return;
            if (!g_inGame.load(std::memory_order_acquire)) return;
            if (g_taskPending.exchange(true, std::memory_order_acq_rel)) return;

            auto* task = new (std::nothrow) CleanupTaskDelegate();
            if (!task) {
                g_taskPending.store(false, std::memory_order_release);
                return;
            }
            g_taskInterface->AddTask(task);
        }

        VOID CALLBACK OnCleanupTimerCallback(PTP_CALLBACK_INSTANCE, PVOID, PTP_TIMER)
        {
            QueueCleanupTask();
        }
    }  // namespace

    ArtLeakConfig LoadConfigFromIni(const std::wstring& iniPath, bool logLegacyNotices)
    {
        ArtLeakConfig cfg{};
        cfg.enabled = ini::ReadBool(iniPath, L"General", L"Enabled", true);

        // New key takes priority; legacy 1.0.0 key may only disable, never enable or loosen.
        const auto detachGuardOpt = ini::TryReadBool(iniPath, L"General", L"DetachGuard");
        if (detachGuardOpt.has_value()) {
            cfg.detachGuard = *detachGuardOpt;
        } else {
            const auto legacyDetach = ini::TryReadBool(iniPath, L"General", L"DetachOrphanFix");
            if (legacyDetach.has_value() && !*legacyDetach) {
                cfg.detachGuard = false;
            }
        }

        const auto cleanupEnabledOpt = ini::TryReadBool(iniPath, L"StuckEffectCleanup", L"Enabled");
        if (cleanupEnabledOpt.has_value()) {
            cfg.stuckEffectCleanup = *cleanupEnabledOpt;
        } else {
            const auto legacyZombie = ini::TryReadBool(iniPath, L"General", L"ZombieMRECleanup");
            if (legacyZombie.has_value() && !*legacyZombie) {
                cfg.stuckEffectCleanup = false;
            }
        }

        cfg.dryRun = ini::ReadBool(iniPath, L"StuckEffectCleanup", L"DryRun", false);
        cfg.minDuplicates = static_cast<std::uint32_t>(ini::ReadClampedInt(
            iniPath, L"StuckEffectCleanup", L"MinDuplicates",
            kMinDuplicatesDefault, kMinDuplicatesFloor, 10000));
        cfg.minAgeSeconds = static_cast<std::uint32_t>(ini::ReadClampedInt(
            iniPath, L"StuckEffectCleanup", L"MinAgeSeconds",
            kMinAgeSecondsDefault, kMinAgeSecondsFloor, 86400));
        cfg.intervalSeconds = static_cast<std::uint32_t>(ini::ReadClampedInt(
            iniPath, L"StuckEffectCleanup", L"IntervalSeconds",
            kIntervalSecondsDefault, kIntervalSecondsFloor, 3600));

        if (logLegacyNotices) {
            if (ini::HasKey(iniPath, L"General", L"PlayerFadeNodeDedup")) {
                Log("[Config] legacy key General.PlayerFadeNodeDedup was removed in 1.0.1 and is ignored");
            }
            if (ini::HasKey(iniPath, L"General", L"DuplicateThreshold") ||
                ini::HasKey(iniPath, L"General", L"PruneIntervalFrames")) {
                Log("[Config] legacy 1.0.0 keys (DuplicateThreshold / PruneIntervalFrames) are ignored; configure [StuckEffectCleanup] instead");
            }
        }

        return cfg;
    }

    ArtLeakMatch FindAndVerifyArtLeakFix(const match::PeImageView& img)
    {
        ArtLeakMatch res{};
        if (!img.text.data || !img.rdata.data || img.pdata.empty()) {
            res.detachFailReason = "PE image view incomplete";
            res.cleanupFailReason = "PE image view incomplete";
            return res;
        }

        std::uint64_t mreBase = 0;
        const std::uintptr_t mreVt = match::FindVtableByRtti(img, "ModelReferenceEffect", &mreBase);
        if (mreVt == 0) {
            res.detachFailReason = "ModelReferenceEffect vtable not found via RTTI";
            res.cleanupFailReason = "ModelReferenceEffect vtable not found via RTTI";
            return res;
        }
        res.mreVtableRva = mreVt;

        // ---- Part 1: ModelReferenceEffect::DetachImpl guard (independent of Part 2) ----
        ArtLeakOffsets detachOff{};
        const std::uintptr_t slot3eRva = match::ReadVtableSlotRva(img, mreVt, detachOff.mreDetachSlot, mreBase);
        if (VerifyDetachImplBody(img, slot3eRva, detachOff, res.detachFailReason)) {
            res.mreDetachImplRva = slot3eRva;
            res.detachFound = true;
        } else {
            // Slot 0x3E may already be hooked by an earlier-loading DLL; recover vanilla body from sibling window.
            std::uintptr_t fallbackRva = 0;
            ArtLeakOffsets fbOff{};
            const char* fbReason = nullptr;
            if (RecoverDetachImplFromSiblingWindow(img, mreVt, mreBase, fallbackRva, fbOff, fbReason)) {
                detachOff = fbOff;
                res.mreDetachImplRva = fallbackRva;
                res.usedDetachSiblingFallback = true;
                res.detachFailReason = nullptr;
                res.detachFound = true;
            } else {
                res.detachFailReason = fbReason ? fbReason : res.detachFailReason;
            }
        }

        // ---- Part 2: Stuck OwnedController ModelReferenceEffect cleanup (independent of Part 1) ----
        ArtLeakOffsets cleanupOff{};
        const std::uintptr_t ownedVt = match::FindVtableByRtti(img, "OwnedController");
        const std::uintptr_t ownedCamVt = match::FindVtableByRtti(img, "OwnedCameraEffectController");
        if (ownedVt == 0 || ownedCamVt == 0) {
            res.cleanupFailReason = "OwnedController or OwnedCameraEffectController vtable not found via RTTI";
        } else if (VerifyMreCleanupMetadata(img, mreVt, mreBase, cleanupOff, res.isFinishedRva, res.cleanupFailReason) &&
                   FindProcessListsAndLock(img, res, cleanupOff)) {
            res.ownedControllerVtableRva = ownedVt;
            res.ownedCameraControllerVtableRva = ownedCamVt;
            res.cleanupFound = true;
        }

        // Merge verified offsets and cross-check shared fields if both subsystems matched.
        if (res.detachFound && res.cleanupFound) {
            if (detachOff.mreArtObject3D != cleanupOff.mreArtObject3D ||
                detachOff.mreFlags != cleanupOff.mreFlags) {
                res.detachFound = false;
                res.cleanupFound = false;
                res.detachFailReason = "Part 1 and Part 2 disagree on ModelReferenceEffect offsets";
                res.cleanupFailReason = "Part 1 and Part 2 disagree on ModelReferenceEffect offsets";
                return res;
            }
            res.offsets = cleanupOff;
            res.offsets.niRefCount = detachOff.niRefCount;
            res.offsets.niParent = detachOff.niParent;
            res.offsets.niDeleteThisSlot = detachOff.niDeleteThisSlot;
            res.offsets.niDetachChild2Slot = detachOff.niDetachChild2Slot;
        } else if (res.detachFound) {
            res.offsets = detachOff;
        } else if (res.cleanupFound) {
            res.offsets = cleanupOff;
        }

        return res;
    }

    void ExecuteDetachOrphanFix(
        void* mre,
        MreDetachFn_t origDetach,
        const ArtLeakOffsets& off,
        std::atomic<std::uint64_t>* callsOut,
        std::atomic<std::uint64_t>* forcedOut,
        bool logFirstFew) noexcept
    {
        if (callsOut) callsOut->fetch_add(1, std::memory_order_relaxed);
        if (!mre || !origDetach) return;

        auto* mb = reinterpret_cast<std::uint8_t*>(mre);
        void* art3D = *reinterpret_cast<void**>(mb + off.mreArtObject3D);
        const std::uint32_t flagsBefore = *reinterpret_cast<const std::uint32_t*>(mb + off.mreFlags);
        if (art3D) {
            InterlockedIncrement(
                reinterpret_cast<volatile LONG*>(reinterpret_cast<std::uint8_t*>(art3D) + off.niRefCount));
        }

        origDetach(mre);

        if (art3D) {
            auto* ab = reinterpret_cast<std::uint8_t*>(art3D);
            void* parent = *reinterpret_cast<void**>(ab + off.niParent);
            if (parent) {
                auto** pvt = *reinterpret_cast<void***>(parent);
                if (pvt) {
                    using DetachChild2Fn_t = void (*)(void*, void*);
                    auto detachChild2 = reinterpret_cast<DetachChild2Fn_t>(pvt[off.niDetachChild2Slot]);
                    if (detachChild2) {
                        detachChild2(parent, art3D);
                        const std::uint64_t n =
                            forcedOut ? (forcedOut->fetch_add(1, std::memory_order_relaxed) + 1u) : 1u;
                        if (logFirstFew && n <= 8u) {
                            Log("[ArtObjectLeakFix] DetachGuard forced detach #%llu (mre=%p art3D=%p parent=%p flags=0x%X)",
                                static_cast<unsigned long long>(n), mre, art3D, parent, flagsBefore);
                        }
                    }
                }
            }

            if (InterlockedDecrement(reinterpret_cast<volatile LONG*>(ab + off.niRefCount)) == 0) {
                auto** avt = *reinterpret_cast<void***>(art3D);
                if (avt) {
                    using DeleteThisFn_t = void (*)(void*);
                    auto deleteThis = reinterpret_cast<DeleteThisFn_t>(avt[off.niDeleteThisSlot]);
                    if (deleteThis) deleteThis(art3D);
                }
            }
        }
    }

    std::uint64_t MarkStuckOwnedMREs(
        void* const* entries,
        std::uint32_t count,
        const StuckCleanupParams& params,
        const ArtLeakOffsets& off,
        StuckGroupReport* outReports,
        std::size_t maxReports,
        std::size_t* outReportCount,
        DiagnosticGroupReport* outDiag,
        std::size_t maxDiag,
        std::size_t* outDiagCount) noexcept
    {
        if (outReportCount) *outReportCount = 0;
        if (outDiagCount) *outDiagCount = 0;
        if (!entries || !params.mreVtable || !params.ownedControllerVtable || !params.ownedCameraControllerVtable ||
            params.minDuplicates < kMinDuplicatesFloor || count < params.minDuplicates) {
            return 0;
        }

        struct Group
        {
            std::uint32_t target = 0;
            const void* artObj = nullptr;
            std::uint32_t count = 0;
            std::uint32_t youngestIdx = 0;
            float youngestAge = 0.0f;
            float oldestAge = 0.0f;
            std::uint32_t marked = 0;
        };

        constexpr int kMaxGroups = 256;
        Group groups[kMaxGroups]{};
        int nGroups = 0;

        // Optional diagnostic aggregation of all active ModelReferenceEffect groups (for first-pass verification).
        struct DiagAccum
        {
            std::uint32_t target = 0;
            const void* artObj = nullptr;
            std::uint32_t totalActive = 0;
            std::uint32_t ownedCtrl = 0;
            std::uint32_t infLife = 0;
            std::uint32_t ageOk = 0;
            const void* sampleCtrlVt = nullptr;
            float sampleLife = 0.0f;
            float minAge = 0.0f;
            float maxAge = 0.0f;
            std::uint32_t sampleFlags = 0;
        };
        constexpr int kMaxDiagGroups = 64;
        DiagAccum diagAcc[kMaxDiagGroups]{};
        int nDiag = 0;
        const bool collectDiag = (outDiag != nullptr && maxDiag > 0);

        bool anyQualifies = false;

        // Pass 1: O(n) single scan collecting qualifying candidate groups and youngest-by-age index.
        for (std::uint32_t i = 0; i < count; ++i) {
            void* eff = entries[i];
            if (!eff) continue;

            if (collectDiag) {
                const void* vt = *reinterpret_cast<const void* const*>(eff);
                if (vt == params.mreVtable) {
                    const auto* eb = reinterpret_cast<const std::uint8_t*>(eff);
                    const std::uint32_t flags = *reinterpret_cast<const std::uint32_t*>(eb + off.mreFlags);
                    if (eb[off.mreFinished] == 0 && (flags & (kMreFlag_Ending | kMreFlag_Finished)) == 0) {
                        const void* art = *reinterpret_cast<const void* const*>(eb + off.mreArtObject);
                        if (art) {
                            const std::uint32_t target = *reinterpret_cast<const std::uint32_t*>(eb + off.mreTarget);
                            const void* ctrl = *reinterpret_cast<const void* const*>(eb + off.mreController);
                            const void* ctrlVt = ctrl ? *reinterpret_cast<const void* const*>(ctrl) : nullptr;
                            const bool isOwned =
                                ctrlVt != nullptr &&
                                (ctrlVt == params.ownedControllerVtable || ctrlVt == params.ownedCameraControllerVtable);
                            const float life = *reinterpret_cast<const float*>(eb + off.mreLifetime);
                            const float age = *reinterpret_cast<const float*>(eb + off.mreAge);

                            int df = -1;
                            for (int k = 0; k < nDiag; ++k) {
                                if (diagAcc[k].target == target && diagAcc[k].artObj == art) {
                                    df = k;
                                    break;
                                }
                            }
                            if (df >= 0) {
                                auto& d = diagAcc[df];
                                d.totalActive++;
                                if (isOwned) d.ownedCtrl++;
                                if (life < 0.0f) d.infLife++;
                                if (age >= params.minAgeSeconds) d.ageOk++;
                                if (age < d.minAge) d.minAge = age;
                                if (age > d.maxAge) d.maxAge = age;
                            } else if (nDiag < kMaxDiagGroups) {
                                diagAcc[nDiag++] = {
                                    target, art, 1u,
                                    isOwned ? 1u : 0u,
                                    (life < 0.0f) ? 1u : 0u,
                                    (age >= params.minAgeSeconds) ? 1u : 0u,
                                    ctrlVt, life, age, age, flags
                                };
                            }
                        }
                    }
                }
            }

            std::uint32_t target = 0;
            const void* art = nullptr;
            float age = 0.0f;
            if (!IsStuckOwnedCandidate(eff, params, off, target, art, age)) continue;

            int found = -1;
            for (int k = 0; k < nGroups; ++k) {
                if (groups[k].target == target && groups[k].artObj == art) {
                    found = k;
                    break;
                }
            }
            if (found >= 0) {
                auto& g = groups[found];
                g.count++;
                if (age < g.youngestAge || (age == g.youngestAge && i > g.youngestIdx)) {
                    g.youngestAge = age;
                    g.youngestIdx = i;
                }
                if (age > g.oldestAge) {
                    g.oldestAge = age;
                }
                if (g.count >= params.minDuplicates) {
                    anyQualifies = true;
                }
            } else if (nGroups < kMaxGroups) {
                groups[nGroups++] = { target, art, 1u, i, age, age, 0u };
            }
        }

        if (collectDiag) {
            std::size_t written = 0;
            for (int k = 0; k < nDiag && written < maxDiag; ++k) {
                if (diagAcc[k].totalActive < params.minDuplicates) continue;
                outDiag[written++] = {
                    diagAcc[k].target,
                    diagAcc[k].artObj,
                    diagAcc[k].totalActive,
                    diagAcc[k].ownedCtrl,
                    diagAcc[k].infLife,
                    diagAcc[k].ageOk,
                    diagAcc[k].sampleCtrlVt,
                    diagAcc[k].sampleLife,
                    diagAcc[k].minAge,
                    diagAcc[k].maxAge,
                    diagAcc[k].sampleFlags
                };
            }
            if (outDiagCount) *outDiagCount = written;
        }

        if (!anyQualifies) return 0;

        // Compact qualifying group indices so Pass 2 only checks qualifying groups (usually 1-2).
        int qualIdx[kMaxGroups]{};
        int nQual = 0;
        for (int k = 0; k < nGroups; ++k) {
            if (groups[k].count >= params.minDuplicates) {
                qualIdx[nQual++] = k;
            }
        }

        // Pass 2: single O(n) pass using the exact same predicate; writes ONLY `finished = 1`.
        std::uint64_t totalMarked = 0;
        for (std::uint32_t i = 0; i < count; ++i) {
            void* eff = entries[i];
            std::uint32_t target = 0;
            const void* art = nullptr;
            float age = 0.0f;
            if (!IsStuckOwnedCandidate(eff, params, off, target, art, age)) continue;

            for (int q = 0; q < nQual; ++q) {
                auto& g = groups[qualIdx[q]];
                if (g.target == target && g.artObj == art) {
                    if (i != g.youngestIdx) {
                        if (!params.dryRun) {
                            reinterpret_cast<std::uint8_t*>(eff)[off.mreFinished] = 1;
                        }
                        g.marked++;
                        totalMarked++;
                    }
                    break;
                }
            }
        }

        if (outReports && maxReports > 0) {
            std::size_t written = 0;
            for (int q = 0; q < nQual && written < maxReports; ++q) {
                const auto& g = groups[qualIdx[q]];
                if (g.marked == 0) continue;
                outReports[written++] = { g.target, g.artObj, g.count, g.marked, g.youngestAge, g.oldestAge };
            }
            if (outReportCount) *outReportCount = written;
        }

        return totalMarked;
    }

    void DiscoverLoadTime(
        const match::PeImageView& img,
        const ArtLeakConfig& cfg,
        const skse::SKSETaskInterface* taskIface)
    {
        g_cfg = cfg;
        g_taskInterface = taskIface;
        g_discovered = false;

        if (!cfg.enabled) {
            Log("[ArtObjectLeakFix] disabled via INI (General.Enabled=0)");
            return;
        }

        g_imageBase = reinterpret_cast<std::uintptr_t>(img.imageBase);
        g_match = FindAndVerifyArtLeakFix(img);
        g_discovered = true;

        Log("[ArtObjectLeakFix] matcher: detachGuard=%d%s (mreVt=+0x%llX detach=+0x%llX art3D=+0x%X flags=+0x%X parent=+0x%X detach2=vt[0x%zX])",
            g_match.detachFound ? 1 : 0,
            g_match.usedDetachSiblingFallback ? " [sibling-fallback]" : "",
            static_cast<unsigned long long>(g_match.mreVtableRva),
            static_cast<unsigned long long>(g_match.mreDetachImplRva),
            g_match.offsets.mreArtObject3D,
            g_match.offsets.mreFlags,
            g_match.offsets.niParent,
            g_match.offsets.niDetachChild2Slot);

        Log("[ArtObjectLeakFix] matcher: stuckCleanup=%d (ownedVt=+0x%llX ownedCamVt=+0x%llX isFin=+0x%llX processLists=+0x%llX lockGuard=+0x%llX life=+0x%X age=+0x%X ctrl=+0x%X target=+0x%X fin=+0x%X art=+0x%X pl=+0x%X/+0x%X/+0x%X)",
            g_match.cleanupFound ? 1 : 0,
            static_cast<unsigned long long>(g_match.ownedControllerVtableRva),
            static_cast<unsigned long long>(g_match.ownedCameraControllerVtableRva),
            static_cast<unsigned long long>(g_match.isFinishedRva),
            static_cast<unsigned long long>(g_match.processListsPtrRva),
            static_cast<unsigned long long>(g_match.spinLockGuardCtorRva),
            g_match.offsets.mreLifetime,
            g_match.offsets.mreAge,
            g_match.offsets.mreController,
            g_match.offsets.mreTarget,
            g_match.offsets.mreFinished,
            g_match.offsets.mreArtObject,
            g_match.offsets.processListsData,
            g_match.offsets.processListsSize,
            g_match.offsets.processListsLock);

        if (cfg.detachGuard && !g_match.detachFound) {
            Log("[ArtObjectLeakFix] [warn] DetachGuard unmatched: %s",
                g_match.detachFailReason ? g_match.detachFailReason : "unknown");
        }
        if (cfg.stuckEffectCleanup && !g_match.cleanupFound) {
            Log("[ArtObjectLeakFix] [warn] StuckEffectCleanup unmatched: %s",
                g_match.cleanupFailReason ? g_match.cleanupFailReason : "unknown");
        }
    }

    bool InstallPostLoad()
    {
        if (!g_discovered || !g_cfg.enabled || g_detachInstalled) return g_detachInstalled;

        if (!g_cfg.detachGuard) {
            Log("[ArtObjectLeakFix] DetachGuard disabled via INI");
            return false;
        }
        if (!g_match.detachFound) {
            Log("[ArtObjectLeakFix] DetachGuard skipped (unmatched)");
            return false;
        }

        g_detachInstalled = hook::PatchVtableSlotAtomic(
            "ModelReferenceEffect::DetachImpl",
            g_imageBase + g_match.mreVtableRva,
            g_match.offsets.mreDetachSlot,
            g_imageBase + g_match.mreDetachImplRva,
            &Hook_MreDetachImpl,
            g_origMreDetach,
            true);
        Log("[ArtObjectLeakFix] DetachGuard installed at kPostLoad: %d / 1", g_detachInstalled ? 1 : 0);
        return g_detachInstalled;
    }

    bool StartCleanupScheduler()
    {
        if (!g_discovered || !g_cfg.enabled || g_cleanupActive) return g_cleanupActive;

        if (!g_cfg.stuckEffectCleanup) {
            Log("[ArtObjectLeakFix] StuckEffectCleanup disabled via INI");
            return false;
        }
        if (!g_match.cleanupFound) {
            Log("[ArtObjectLeakFix] StuckEffectCleanup skipped (unmatched)");
            return false;
        }
        if (!g_taskInterface || g_taskInterface->interfaceVersion < 1u || !g_taskInterface->AddTask) {
            Log("[ArtObjectLeakFix] [warn] SKSE TaskInterface unavailable; StuckEffectCleanup disabled");
            return false;
        }

        g_cleanupTimer = CreateThreadpoolTimer(&OnCleanupTimerCallback, nullptr, nullptr);
        if (!g_cleanupTimer) {
            Log("[ArtObjectLeakFix] [warn] CreateThreadpoolTimer failed (%lu); StuckEffectCleanup disabled",
                GetLastError());
            return false;
        }

        g_cleanupActive = true;
        const DWORD periodMs = g_cfg.intervalSeconds * 1000u;
        const LONGLONG due100ns = -static_cast<LONGLONG>(periodMs) * 10000LL;
        FILETIME due{};
        due.dwLowDateTime = static_cast<DWORD>(due100ns & 0xFFFFFFFFull);
        due.dwHighDateTime = static_cast<DWORD>((due100ns >> 32) & 0xFFFFFFFFull);
        SetThreadpoolTimer(g_cleanupTimer, &due, periodMs, 500u);

        Log("[ArtObjectLeakFix] StuckEffectCleanup scheduled via SKSE TaskInterface (dryRun=%d, minDuplicates=%u, minAge=%us, interval=%us)",
            g_cfg.dryRun ? 1 : 0,
            g_cfg.minDuplicates,
            g_cfg.minAgeSeconds,
            g_cfg.intervalSeconds);
        return true;
    }

    void OnPreLoadGame() noexcept
    {
        g_inGame.store(false, std::memory_order_release);
    }

    void OnGameLoaded() noexcept
    {
        g_inGame.store(true, std::memory_order_release);
        g_diagnosticPending.store(true, std::memory_order_release);
        QueueCleanupTask();
    }

    void LogSummary(const char* phase)
    {
        Log("[ArtObjectLeakFix] summary (%s): detachCalls=%llu forcedDetaches=%llu stuckMarked=%llu passes=%llu",
            phase ? phase : "unknown",
            static_cast<unsigned long long>(g_mreDetachCalls.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_mreForceDetached.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_stuckEffectsMarked.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_cleanupPasses.load(std::memory_order_relaxed)));
    }
}  // namespace aolf
