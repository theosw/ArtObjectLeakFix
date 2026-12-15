#include "art_object_leak_fix.h"

#include "common/detour.h"
#include "common/logger.h"

#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <vector>

namespace aolf
{
    namespace
    {
        using SpinLockGuardCtorFn_t = void* (*)(void** guardOut, void* spinLock);
        using MainDrawFn_t = void (*)(std::uintptr_t a1, std::uintptr_t a2, std::uintptr_t a3, std::uintptr_t a4);

        ArtLeakConfig g_cfg{};
        ArtLeakMatch g_match{};
        std::uintptr_t g_imageBase = 0;

        bool g_detachInstalled = false;
        bool g_mainDrawInstalled = false;
        bool g_zombieEnabled = false;
        bool g_dedupEnabled = false;

        MreDetachFn_t g_origMreDetach = nullptr;
        MainDrawFn_t g_origMainDraw = nullptr;

        std::atomic<std::uint64_t> g_mreDetachCalls{ 0 };
        std::atomic<std::uint64_t> g_mreForceDetached{ 0 };
        std::atomic<std::uint64_t> g_mreZombiesKilled{ 0 };
        std::atomic<std::uint64_t> g_fadeNodesPruned{ 0 };
        std::atomic<std::uint64_t> g_maintenancePasses{ 0 };
        std::atomic<std::uint32_t> g_pruneCountdown{ 0 };
        std::uint64_t g_mainDrawFrames = 0;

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

        // Matches ModelReferenceEffect::DetachImpl body and extracts all runtime offsets directly from machine code.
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
                if (((modrm >> 6) & 3u) != 2u || ((modrm >> 3) & 7u) != 2u) continue;  // mod=10, reg=rdx
                const std::uint8_t rm = modrm & 7u;
                if (rm == 4u) continue;  // SIB
                const bool ext = (fn[i] == 0x49);
                const std::uint32_t candArt = match::ReadU32(fn + i + 3);
                if (candArt < 0x80 || candArt > 0x200) continue;

                // test rdx, rdx
                if (fn[i + 7] != 0x48 || fn[i + 8] != 0x85 || fn[i + 9] != 0xD2) continue;

                std::size_t p = i + 10;
                if (fn[p] == 0x74) {
                    p += 2;
                } else if (p + 6 <= len && fn[p] == 0x0F && fn[p + 1] == 0x84) {
                    p += 6;
                } else {
                    continue;
                }

                // test byte ptr [base + flagsOff], 1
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
            //   mov rcx, [base + art3dOff]
            //   ...
            //   lock xadd [rcx + refCountOff], reg   (F0 0F C1 [mod=01, rm=1] imm8)
            //   ...
            //   call [rax + deleteThisByteOff]       (FF 50 imm8)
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

        // Extracts age, finished, target, flags, artObject offsets from ModelReferenceEffect::Init (vt[0x36])
        // and lifetime offset from ModelReferenceEffect::Update (vt[0x28]), and verifies GetType (vt[0x2C]) == 9.
        bool VerifyMreMetadata(
            const match::PeImageView& img,
            std::uintptr_t mreVtRva,
            std::uint64_t ptrBase,
            ArtLeakOffsets& off,
            const char*& failReason) noexcept
        {
            // 1. Verify vt[0x2C] (GetType) == `mov eax, 9; ret` (B8 09 00 00 00 C3)
            const std::uintptr_t getTypeRva = match::ReadVtableSlotRva(img, mreVtRva, off.mreGetTypeSlot, ptrBase);
            if (!match::InRange(getTypeRva, img.text.rva, img.text.size) ||
                (getTypeRva - img.text.rva) + 6 > img.text.size) {
                failReason = "ModelReferenceEffect::GetType out of .text";
                return false;
            }
            const std::uint8_t* gt = img.text.data + (getTypeRva - img.text.rva);
            static constexpr std::uint8_t kGetType9[6] = { 0xB8, 0x09, 0x00, 0x00, 0x00, 0xC3 };
            if (std::memcmp(gt, kGetType9, sizeof(kGetType9)) != 0) {
                failReason = "ModelReferenceEffect::GetType does not return kRefModel (9)";
                return false;
            }

            // 2. Inspect MRE::Init (vt[0x36]) to extract age, finished, target, flags, artObject offsets.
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

            std::uint32_t ageOff = 0;
            std::uint32_t finishedOff = 0;
            std::uint32_t targetOff = 0;
            std::uint32_t flagsOff = 0;
            std::uint32_t artObjOff = 0;
            std::uint8_t thisRm = 0xFF;

            // Find `movss [this + ageOff], xmm0` (F3 0F 11 [mod=01, reg=0, rm=this] disp8)
            for (std::size_t i = 0; i + 5 <= ilen; ++i) {
                if (initFn[i] == 0xF3 && initFn[i + 1] == 0x0F && initFn[i + 2] == 0x11 &&
                    ((initFn[i + 3] & 0xF8u) == 0x40u)) {
                    const std::uint8_t rm = initFn[i + 3] & 7u;
                    if (rm != 4u && initFn[i + 4] >= 0x10 && initFn[i + 4] <= 0x30) {
                        thisRm = rm;
                        ageOff = initFn[i + 4];
                        break;
                    }
                }
            }
            if (thisRm == 0xFF) {
                failReason = "ModelReferenceEffect::Init age store not found";
                return false;
            }

            for (std::size_t i = 0; i + 7 <= ilen; ++i) {
                // mov byte ptr [this + finishedOff], al  (88 [mod=01, reg=0, rm=this] disp8)
                if (finishedOff == 0 && initFn[i] == 0x88 &&
                    initFn[i + 1] == static_cast<std::uint8_t>(0x40u | thisRm) &&
                    initFn[i + 2] >= 0x30 && initFn[i + 2] <= 0x60) {
                    finishedOff = initFn[i + 2];
                }
                // lea rcx, [this + targetOff]  (48 8D [mod=01, reg=1(rcx), rm=this] disp8)
                if (targetOff == 0 && initFn[i] == 0x48 && initFn[i + 1] == 0x8D &&
                    initFn[i + 2] == static_cast<std::uint8_t>(0x48u | thisRm) &&
                    initFn[i + 3] >= 0x28 && initFn[i + 3] < 0x50) {
                    targetOff = initFn[i + 3];
                }
                // or dword ptr [this + flagsOff], 2  (83 [mod=10, reg=1, rm=this] disp32 02)
                if (flagsOff == 0 && initFn[i] == 0x83 &&
                    initFn[i + 1] == static_cast<std::uint8_t>(0x88u | thisRm) &&
                    initFn[i + 6] == 0x02) {
                    const std::uint32_t cand = match::ReadU32(initFn + i + 2);
                    if (cand >= 0x80 && cand <= 0x200) flagsOff = cand;
                }
                // mov rdx, [this + artObjOff]  (48 8B [mod=10, reg=2(rdx), rm=this] disp32)
                if (artObjOff == 0 && initFn[i] == 0x48 && initFn[i + 1] == 0x8B &&
                    initFn[i + 2] == static_cast<std::uint8_t>(0x90u | thisRm)) {
                    const std::uint32_t cand = match::ReadU32(initFn + i + 3);
                    if (cand >= 0x80 && cand <= 0x200) artObjOff = cand;
                }
            }

            if (finishedOff == 0 || targetOff == 0 || flagsOff == 0 || artObjOff == 0) {
                failReason = "ModelReferenceEffect::Init field offsets incomplete";
                return false;
            }
            if (flagsOff != off.mreFlags) {
                failReason = "ModelReferenceEffect::Init flags offset disagrees with DetachImpl";
                return false;
            }

            // 3. Inspect MRE::Update (vt[0x28]) for `mov eax, [reg + ageOff]; mov [reg + lifetimeOff], eax`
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

            std::uint32_t lifetimeOff = 0;
            for (std::size_t i = 0; i + 6 <= ulen; ++i) {
                if (updFn[i] == 0x8B && ((updFn[i + 1] & 0xF8u) == 0x40u) && updFn[i + 2] == ageOff &&
                    updFn[i + 3] == 0x89 && updFn[i + 4] == updFn[i + 1] &&
                    updFn[i + 5] >= 0x08 && updFn[i + 5] < ageOff) {
                    lifetimeOff = updFn[i + 5];
                    break;
                }
            }
            if (lifetimeOff == 0) {
                failReason = "ModelReferenceEffect::Update lifetime offset not found";
                return false;
            }

            off.mreLifetime = lifetimeOff;
            off.mreAge = ageOff;
            off.mreTarget = targetOff;
            off.mreFinished = finishedOff;
            off.mreArtObject = artObjOff;
            return true;
        }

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
            ArtLeakMatch& out)
        {
            std::uint64_t ptrBase = 0;
            const std::uintptr_t refVt = match::FindVtableByRtti(img, "ReferenceEffect", &ptrBase);
            if (refVt == 0) {
                out.zombieFailReason = "ReferenceEffect vtable not found via RTTI";
                return false;
            }
            const std::uintptr_t refGetRtti = match::ReadVtableSlotRva(img, refVt, 2, ptrBase);
            std::uintptr_t refNiRttiRva = 0;
            if (!ReadGetRttiTarget(img, refGetRtti, refNiRttiRva)) {
                out.zombieFailReason = "ReferenceEffect::GetRTTI did not resolve NiRTTI global";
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

                // Find a call to BSSpinLockGuard::ctor prior to the NiRTTI_ReferenceEffect LEA.
                for (std::size_t callOff = 0; callOff + 5 <= rttiPos; ++callOff) {
                    if (fn[callOff] != 0xE8) continue;
                    const std::uintptr_t callSiteRva = rng->beginRva + callOff;
                    const std::uintptr_t calleeRva = match::DecodeRel32(callSiteRva + 5, fn + callOff + 1);
                    if (!IsSpinLockGuardCtor(img, calleeRva)) continue;

                    // Look back within 24 bytes for `lea rdx, [base + lockOff32]`
                    // Encoding: 48/49 8D [mod=10, reg=2(rdx), rm=b] disp32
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

                    // Look back within 16 bytes before leaLockPos for `mov base, [rip + disp32]`
                    // Encoding: (baseExt ? 4C : 48) 8B [mod=00, reg=baseRm, rm=101] disp32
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

                    // Look between callOff+5 and rttiPos for:
                    //   size load from [base + (lockOff - 0x08)]
                    //   data load from [base + (lockOff - 0x18)]
                    const std::uint32_t expectSizeOff = lockOff - 0x08u;
                    const std::uint32_t expectDataOff = lockOff - 0x18u;
                    bool sawSize = false;
                    bool sawData = false;
                    for (std::size_t j = callOff + 5; j + 6 <= rttiPos; ++j) {
                        // 32-bit mov reg, [base + expectSizeOff]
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
                        // 64-bit mov reg, [base + expectDataOff]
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
                out.zombieFailReason = conflict
                    ? "ProcessLists magicEffects/lock match ambiguous (conflicting candidates)"
                    : "ProcessLists magicEffects/lock function not found";
                return false;
            }

            out.processListsPtrRva = bestPlPtr;
            out.spinLockGuardCtorRva = bestGuardCtor;
            out.offsets.processListsData = bestDataOff;
            out.offsets.processListsSize = bestSizeOff;
            out.offsets.processListsLock = bestLockOff;
            return true;
        }

        // Verifies NiNode::DetachChildAt1/2 and extracts NiNode::children (_data, _size) offsets,
        // plus resolves NiRTTI_BSFadeNode from BSFadeNode::GetRTTI.
        bool VerifyNiNodeAndFadeNode(
            const match::PeImageView& img,
            ArtLeakMatch& out) noexcept
        {
            std::uint64_t ptrBase = 0;
            const std::uintptr_t niVt = match::FindVtableByRtti(img, "NiNode", &ptrBase);
            if (niVt == 0) {
                out.drawDedupFailReason = "NiNode vtable not found via RTTI";
                return false;
            }

            // NiNode::DetachChildAt1 (vt[0x39]) extracts children size (+0x122) and data (+0x118).
            const std::uintptr_t dca1Rva = match::ReadVtableSlotRva(img, niVt, 0x39, ptrBase);
            const pe::RuntimeFuncRange* rng = pe::FindRuntimeFunction(img.pdata, dca1Rva);
            if (!rng || rng->beginRva != dca1Rva) {
                out.drawDedupFailReason = "NiNode::DetachChildAt1 not found in .pdata";
                return false;
            }
            const std::size_t len = rng->endRva - rng->beginRva;
            if (len < 0x60 || len > 0x200 || !match::InRange(dca1Rva, img.text.rva, img.text.size) ||
                (dca1Rva - img.text.rva) + len > img.text.size) {
                out.drawDedupFailReason = "NiNode::DetachChildAt1 out of bounds";
                return false;
            }
            const std::uint8_t* fn = img.text.data + (dca1Rva - img.text.rva);

            std::uint32_t szOff = 0;
            std::uint32_t dataOff = 0;
            const std::size_t scanLim = std::min<std::size_t>(len, 0x50);
            for (std::size_t i = 0; i + 7 <= scanLim; ++i) {
                // movzx eax, word ptr [rcx + szOff]  (0F B7 81 disp32)
                if (szOff == 0 && fn[i] == 0x0F && fn[i + 1] == 0xB7 && fn[i + 2] == 0x81) {
                    const std::uint32_t cand = match::ReadU32(fn + i + 3);
                    if (cand >= 0x100 && cand <= 0x200) szOff = cand;
                }
                // mov rax, qword ptr [rcx + dataOff]  (48 8B 81 disp32)
                if (dataOff == 0 && fn[i] == 0x48 && fn[i + 1] == 0x8B && fn[i + 2] == 0x81) {
                    const std::uint32_t cand = match::ReadU32(fn + i + 3);
                    if (cand >= 0x100 && cand <= 0x200) dataOff = cand;
                }
            }
            if (szOff == 0 || dataOff == 0 || dataOff + 0x0Au != szOff) {
                out.drawDedupFailReason = "NiNode::children offsets failed structural verification";
                return false;
            }

            // Verify NiNode::DetachChildAt2 (vt[0x3A]) is in .text and calls vt[0x39] ([rax + 0x1C8]).
            const std::uintptr_t dca2Rva = match::ReadVtableSlotRva(img, niVt, 0x3A, ptrBase);
            const pe::RuntimeFuncRange* rng2 = pe::FindRuntimeFunction(img.pdata, dca2Rva);
            if (!rng2 || rng2->beginRva != dca2Rva || !match::InRange(dca2Rva, img.text.rva, img.text.size)) {
                out.drawDedupFailReason = "NiNode::DetachChildAt2 not found";
                return false;
            }
            const std::size_t len2 = rng2->endRva - rng2->beginRva;
            if (len2 < 0x20 || len2 > 0xA0 || (dca2Rva - img.text.rva) + len2 > img.text.size) {
                out.drawDedupFailReason = "NiNode::DetachChildAt2 size out of bounds";
                return false;
            }
            static constexpr std::uint8_t kCallVt39[6] = { 0xFF, 0x90, 0xC8, 0x01, 0x00, 0x00 };
            if (match::FindBytes(img.text.data + (dca2Rva - img.text.rva), len2, 0, len2, kCallVt39, sizeof(kCallVt39)) == match::kNotFound) {
                out.drawDedupFailReason = "NiNode::DetachChildAt2 does not dispatch to DetachChildAt1";
                return false;
            }

            // Resolve NiRTTI_BSFadeNode via BSFadeNode::GetRTTI (vt[2]).
            std::uint64_t bfBase = 0;
            const std::uintptr_t bfVt = match::FindVtableByRtti(img, "BSFadeNode", &bfBase);
            if (bfVt == 0) {
                out.drawDedupFailReason = "BSFadeNode vtable not found via RTTI";
                return false;
            }
            const std::uintptr_t bfGetRtti = match::ReadVtableSlotRva(img, bfVt, 2, bfBase);
            std::uintptr_t bfNiRttiRva = 0;
            if (!ReadGetRttiTarget(img, bfGetRtti, bfNiRttiRva)) {
                out.drawDedupFailReason = "BSFadeNode::GetRTTI did not resolve NiRTTI global";
                return false;
            }

            out.offsets.niChildrenData = dataOff;
            out.offsets.niChildrenSize = szOff;
            out.offsets.niDetachChildAt2Slot = 0x3A;
            out.niRttiBSFadeNodeRva = bfNiRttiRva;
            return true;
        }

        // Resolves PlayerCharacter::Get3D1 slot, PlayerCharacter singleton, Main::Draw, and its unique E8 call site.
        bool FindMainDrawAndPlayer(const match::PeImageView& img, ArtLeakMatch& out)
        {
            std::uint64_t pcBase = 0;
            const std::uintptr_t pcVt = match::FindVtableByRtti(img, "PlayerCharacter", &pcBase);
            if (pcVt == 0) {
                out.drawDedupFailReason = "PlayerCharacter vtable not found via RTTI";
                return false;
            }

            // Locate Get3D1(bool firstPerson): `test dl, dl; je +8; mov rax, [rcx + disp32]; ret`
            std::size_t get3d1Slot = 0;
            for (std::size_t slot = 0x6C; slot <= 0x74; ++slot) {
                const std::uintptr_t fnRva = match::ReadVtableSlotRva(img, pcVt, slot, pcBase);
                if (!match::InRange(fnRva, img.text.rva, img.text.size)) continue;
                const std::size_t off = fnRva - img.text.rva;
                if (off + 12 > img.text.size) continue;
                const std::uint8_t* p = img.text.data + off;
                if (p[0] == 0x84 && p[1] == 0xD2 && p[2] == 0x74 &&
                    p[4] == 0x48 && p[5] == 0x8B && p[6] == 0x81 && p[11] == 0xC3) {
                    get3d1Slot = slot;
                    break;
                }
            }
            if (get3d1Slot == 0) {
                out.drawDedupFailReason = "PlayerCharacter::Get3D1 vtable slot not found";
                return false;
            }
            const auto get3d1ByteOff = static_cast<std::uint32_t>(get3d1Slot * 8u);

            // Find Main::Draw: near the start of a large function (>= 0x600 bytes), loads g_thePlayer
            // and calls Get3D1(true):
            //   Ordering 1 (MSVC 2019/2022): 48 8B 0D [disp32] 48 8B 01 B2 01 FF 90 [get3d1ByteOff]
            //   Ordering 2 (MSVC 2015 SE):   48 8B 0D [disp32] B2 01 48 8B 01 FF 90 [get3d1ByteOff]
            std::uintptr_t mainDrawRva = 0;
            std::uintptr_t playerPtrRva = 0;
            int drawHits = 0;

            const std::uint8_t* t = img.text.data;
            const std::size_t tSz = img.text.size;
            for (std::size_t i = 0; i + 18 <= tSz; ++i) {
                if (t[i] != 0x48 || t[i + 1] != 0x8B || t[i + 2] != 0x0D) continue;
                const bool ord1 = (t[i + 7] == 0x48 && t[i + 8] == 0x8B && t[i + 9] == 0x01 &&
                                   t[i + 10] == 0xB2 && t[i + 11] == 0x01);
                const bool ord2 = (t[i + 7] == 0xB2 && t[i + 8] == 0x01 &&
                                   t[i + 9] == 0x48 && t[i + 10] == 0x8B && t[i + 11] == 0x01);
                if (!ord1 && !ord2) continue;
                if (t[i + 12] != 0xFF || t[i + 13] != 0x90) continue;
                if (match::ReadU32(t + i + 14) != get3d1ByteOff) continue;

                const std::uintptr_t siteRva = img.text.rva + i;
                const pe::RuntimeFuncRange* fr = pe::FindRuntimeFunction(img.pdata, siteRva);
                if (!fr) continue;
                const std::size_t flen = fr->endRva - fr->beginRva;
                if (flen < 0x600 || (siteRva - fr->beginRva) >= 0xA0) continue;

                mainDrawRva = fr->beginRva;
                playerPtrRva = match::DecodeRel32(siteRva + 7, t + i + 3);
                ++drawHits;
            }

            if (drawHits != 1) {
                out.drawDedupFailReason = (drawHits == 0) ? "Main::Draw not found" : "Main::Draw match ambiguous";
                return false;
            }

            // Locate Main::Draw's unique E8 call site inside its wrapper function.
            const auto callSites = match::FindCallSitesTo(img, mainDrawRva);
            std::uintptr_t matchedSite = 0;
            bool usedFallback = false;

            auto verifyWrapperAfterCall = [&](std::uintptr_t siteRva) -> bool {
                const pe::RuntimeFuncRange* wfr = pe::FindRuntimeFunction(img.pdata, siteRva);
                if (!wfr) return false;
                const std::size_t wlen = wfr->endRva - wfr->beginRva;
                if (wlen < 0x60 || wlen > 0x380) return false;
                const std::size_t after = (siteRva - img.text.rva) + 5;
                for (std::size_t pad = 0; pad <= 2 && after + pad + 7 <= img.text.size; ++pad) {
                    if (pad > 0 && img.text.data[after + pad - 1] != 0x90) break;
                    const std::uint8_t* p = img.text.data + after + pad;
                    // mov byte ptr [rip + disp32], 0  (C6 05 disp32 00)
                    if (p[0] == 0xC6 && p[1] == 0x05 && p[6] == 0x00) {
                        return true;
                    }
                }
                return false;
            };

            if (callSites.size() == 1 && verifyWrapperAfterCall(callSites[0])) {
                matchedSite = callSites[0];
            } else if (callSites.empty()) {
                // Coexistence fallback: another plugin loaded before us already redirected the E8 site.
                // Match the unique Main::Draw wrapper tail:
                //   44 0F B6 C0  8B D6  48 8B CD  E8 ?? ?? ?? ??  [90?]  C6 05 ?? ?? ?? ?? 00
                static constexpr std::uint8_t kPreCall[10] = {
                    0x44, 0x0F, 0xB6, 0xC0, 0x8B, 0xD6, 0x48, 0x8B, 0xCD, 0xE8
                };
                int fbHits = 0;
                std::size_t pos = 0;
                while (pos + 22 <= tSz) {
                    const std::size_t found = match::FindBytes(t, tSz, pos, tSz, kPreCall, sizeof(kPreCall));
                    if (found == match::kNotFound) break;
                    const std::uintptr_t candSite = img.text.rva + found + 9;
                    if (verifyWrapperAfterCall(candSite)) {
                        matchedSite = candSite;
                        ++fbHits;
                    }
                    pos = found + 1;
                }
                if (fbHits == 1) {
                    usedFallback = true;
                } else {
                    matchedSite = 0;
                }
            }

            if (matchedSite == 0) {
                out.drawDedupFailReason = "Main::Draw call site could not be uniquely verified";
                return false;
            }

            out.offsets.playerGet3D1Slot = get3d1Slot;
            out.mainDrawRva = mainDrawRva;
            out.mainDrawCallSiteRva = matchedSite;
            out.usedMainDrawFallback = usedFallback;
            out.playerSingletonRva = playerPtrRva;
            return true;
        }

        void Hook_MreDetachImpl(void* mre)
        {
            ExecuteDetachOrphanFix(mre, g_origMreDetach, g_match.offsets, &g_mreDetachCalls, &g_mreForceDetached);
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

        void RunZombieMreCleanup()
        {
            if (!g_zombieEnabled || g_imageBase == 0) return;
            auto* pl = *reinterpret_cast<std::uint8_t* const*>(g_imageBase + g_match.processListsPtrRva);
            if (!pl) return;

            auto* lock = reinterpret_cast<volatile LONG*>(pl + g_match.offsets.processListsLock);
            auto guardCtor = reinterpret_cast<SpinLockGuardCtorFn_t>(g_imageBase + g_match.spinLockGuardCtorRva);
            void* guardSlot = nullptr;
            guardCtor(&guardSlot, const_cast<LONG*>(lock));

            auto* const* arr = *reinterpret_cast<void* const* const*>(pl + g_match.offsets.processListsData);
            const std::uint32_t sz = *reinterpret_cast<const std::uint32_t*>(pl + g_match.offsets.processListsSize);

            std::uint64_t killed = 0;
            if (arr && sz >= g_cfg.duplicateThreshold && sz < 131072u) {
                killed = MarkDuplicateZombieMREs(arr, sz, g_cfg.duplicateThreshold, g_match.offsets, true);
            }

            UnlockBSSpinLock(lock);

            if (killed > 0) {
                g_mreZombiesKilled.fetch_add(killed, std::memory_order_relaxed);
            }
        }

        void RunPlayerFadeNodeDedup()
        {
            if (!g_dedupEnabled || g_imageBase == 0) return;
            void* player = *reinterpret_cast<void* const*>(g_imageBase + g_match.playerSingletonRva);
            if (!player) return;

            auto** pvt = *reinterpret_cast<void***>(player);
            if (!pvt) return;
            using Get3D1Fn_t = void* (*)(void*, std::uint8_t);
            auto get3D1 = reinterpret_cast<Get3D1Fn_t>(pvt[g_match.offsets.playerGet3D1Slot]);
            if (!get3D1) return;

            const void* expectedRtti =
                g_match.niRttiBSFadeNodeRva ? reinterpret_cast<const void*>(g_imageBase + g_match.niRttiBSFadeNodeRva)
                                            : nullptr;

            std::uint64_t pruned = 0;
            void* root1st = get3D1(player, 1);
            if (root1st) {
                PruneDuplicateFadeNodesRec(root1st, 0, g_cfg.duplicateThreshold, expectedRtti, g_match.offsets, pruned, true);
            }
            void* root3rd = get3D1(player, 0);
            if (root3rd && root3rd != root1st) {
                PruneDuplicateFadeNodesRec(root3rd, 0, g_cfg.duplicateThreshold, expectedRtti, g_match.offsets, pruned, true);
            }
            if (pruned > 0) {
                g_fadeNodesPruned.fetch_add(pruned, std::memory_order_relaxed);
            }
        }

        void Hook_MainDraw(std::uintptr_t a1, std::uintptr_t a2, std::uintptr_t a3, std::uintptr_t a4)
        {
            ++g_mainDrawFrames;

            bool runNow = false;
            const std::uint32_t cd = g_pruneCountdown.load(std::memory_order_relaxed);
            if (cd > 0) {
                if (g_pruneCountdown.fetch_sub(1, std::memory_order_relaxed) == 1u) {
                    runNow = true;
                }
            } else {
                const std::uint64_t interval = g_cfg.pruneIntervalFrames;
                if (interval > 0 && (g_mainDrawFrames % interval) == (interval / 2u)) {
                    runNow = true;
                }
            }

            if (runNow) {
                g_maintenancePasses.fetch_add(1, std::memory_order_relaxed);
                RunZombieMreCleanup();
                RunPlayerFadeNodeDedup();
            }

            g_origMainDraw(a1, a2, a3, a4);
        }
    }  // namespace

    ArtLeakMatch FindAndVerifyArtLeakFix(const match::PeImageView& img)
    {
        ArtLeakMatch res{};
        if (!img.text.data || !img.rdata.data || img.pdata.empty()) {
            res.detachFailReason = "PE image view incomplete";
            res.zombieFailReason = "PE image view incomplete";
            res.drawDedupFailReason = "PE image view incomplete";
            return res;
        }

        // ---- Part 1: ModelReferenceEffect::DetachImpl ----
        std::uint64_t mreBase = 0;
        const std::uintptr_t mreVt = match::FindVtableByRtti(img, "ModelReferenceEffect", &mreBase);
        if (mreVt == 0) {
            res.detachFailReason = "ModelReferenceEffect vtable not found via RTTI";
        } else {
            const std::uintptr_t detachRva = match::ReadVtableSlotRva(img, mreVt, res.offsets.mreDetachSlot, mreBase);
            if (VerifyDetachImplBody(img, detachRva, res.offsets, res.detachFailReason)) {
                res.mreVtableRva = mreVt;
                res.mreDetachImplRva = detachRva;
                res.detachFound = true;
            }
        }

        // ---- Part 2: ProcessLists zombie MRE cleanup ----
        if (!res.detachFound) {
            res.zombieFailReason = "ModelReferenceEffect vtable/DetachImpl prerequisite not matched";
        } else if (VerifyMreMetadata(img, mreVt, mreBase, res.offsets, res.zombieFailReason) &&
                   FindProcessListsAndLock(img, res)) {
            res.zombieFound = true;
        }

        // ---- Part 3: Main::Draw + Player skeleton BSFadeNode dedup ----
        if (VerifyNiNodeAndFadeNode(img, res) && FindMainDrawAndPlayer(img, res)) {
            res.drawDedupFound = true;
        }

        return res;
    }

    void ExecuteDetachOrphanFix(
        void* mre,
        MreDetachFn_t origDetach,
        const ArtLeakOffsets& off,
        std::atomic<std::uint64_t>* callsOut,
        std::atomic<std::uint64_t>* forcedOut) noexcept
    {
        if (callsOut) callsOut->fetch_add(1, std::memory_order_relaxed);
        if (!mre || !origDetach) return;

        auto* mb = reinterpret_cast<std::uint8_t*>(mre);
        void* art3D = *reinterpret_cast<void**>(mb + off.mreArtObject3D);
        if (art3D) {
            InterlockedIncrement(reinterpret_cast<volatile LONG*>(reinterpret_cast<std::uint8_t*>(art3D) + off.niRefCount));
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
                        if (forcedOut) forcedOut->fetch_add(1, std::memory_order_relaxed);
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

    std::uint64_t MarkDuplicateZombieMREs(
        void* const* entries,
        std::uint32_t count,
        std::uint32_t duplicateThreshold,
        const ArtLeakOffsets& off,
        bool logDetails)
    {
        if (!entries || duplicateThreshold < 2u || count < duplicateThreshold) return 0;

        using GetTypeFn_t = std::uint32_t (*)(void*);
        constexpr std::uint32_t kTempEffectType_RefModel = 9u;
        constexpr std::uint32_t kMreFlag_Finished = 8u;

        struct Group
        {
            std::uint32_t target = 0;
            void* artObj = nullptr;
            std::uint32_t count = 0;
            std::uint32_t lastIdx = 0;
        };

        constexpr int kMaxGroups = 256;
        Group groups[kMaxGroups]{};
        int nGroups = 0;

        for (std::uint32_t i = 0; i < count; ++i) {
            void* eff = entries[i];
            if (!eff) continue;
            auto** vt = *reinterpret_cast<void***>(eff);
            if (!vt) continue;
            auto getType = reinterpret_cast<GetTypeFn_t>(vt[off.mreGetTypeSlot]);
            if (!getType || getType(eff) != kTempEffectType_RefModel) continue;

            const auto* eb = reinterpret_cast<const std::uint8_t*>(eff);
            const std::uint32_t flags = *reinterpret_cast<const std::uint32_t*>(eb + off.mreFlags);
            if (eb[off.mreFinished] != 0 || (flags & kMreFlag_Finished) != 0) continue;

            const std::uint32_t target = *reinterpret_cast<const std::uint32_t*>(eb + off.mreTarget);
            void* art = *reinterpret_cast<void* const*>(eb + off.mreArtObject);
            if (!art) continue;

            int found = -1;
            for (int k = 0; k < nGroups; ++k) {
                if (groups[k].target == target && groups[k].artObj == art) {
                    found = k;
                    break;
                }
            }
            if (found >= 0) {
                groups[found].count++;
                groups[found].lastIdx = i;
            } else if (nGroups < kMaxGroups) {
                groups[nGroups++] = { target, art, 1u, i };
            }
        }

        std::uint64_t totalKilled = 0;
        for (int k = 0; k < nGroups; ++k) {
            if (groups[k].count < duplicateThreshold) continue;
            std::uint32_t groupKilled = 0;
            for (std::uint32_t i = 0; i < groups[k].lastIdx; ++i) {
                void* eff = entries[i];
                if (!eff) continue;
                auto** vt = *reinterpret_cast<void***>(eff);
                if (!vt) continue;
                auto getType = reinterpret_cast<GetTypeFn_t>(vt[off.mreGetTypeSlot]);
                if (!getType || getType(eff) != kTempEffectType_RefModel) continue;

                auto* eb = reinterpret_cast<std::uint8_t*>(eff);
                if (*reinterpret_cast<const std::uint32_t*>(eb + off.mreTarget) != groups[k].target) continue;
                if (*reinterpret_cast<void* const*>(eb + off.mreArtObject) != groups[k].artObj) continue;

                auto* flagsPtr = reinterpret_cast<std::uint32_t*>(eb + off.mreFlags);
                if (eb[off.mreFinished] != 0 && (*flagsPtr & kMreFlag_Finished) != 0) continue;

                eb[off.mreFinished] = 1;
                *flagsPtr |= kMreFlag_Finished;
                *reinterpret_cast<float*>(eb + off.mreLifetime) = 0.0f;
                *reinterpret_cast<float*>(eb + off.mreAge) = 9999.0f;
                ++groupKilled;
                ++totalKilled;
            }
            if (logDetails && groupKilled > 0) {
                Log("[ArtObjectLeakFix] marked %u zombie ModelReferenceEffects finished in ProcessLists (target=0x%X art=%p, kept newest 1 of %u)",
                    groupKilled, groups[k].target, groups[k].artObj, groups[k].count);
            }
        }

        return totalKilled;
    }

    void PruneDuplicateFadeNodesRec(
        void* obj,
        int depth,
        std::uint32_t duplicateThreshold,
        const void* expectedFadeNodeRtti,
        const ArtLeakOffsets& off,
        std::uint64_t& prunedOut,
        bool logDetails)
    {
        if (!obj || depth > 32 || duplicateThreshold < 2u) return;

        auto** vt = *reinterpret_cast<void***>(obj);
        if (!vt) return;
        using AsNodeFn_t = void* (*)(void*);
        auto asNode = reinterpret_cast<AsNodeFn_t>(vt[off.niAsNodeSlot]);
        if (!asNode) return;
        void* node = asNode(obj);
        if (!node) return;

        auto* nb = reinterpret_cast<std::uint8_t*>(node);
        std::uint16_t sz = *reinterpret_cast<const std::uint16_t*>(nb + off.niChildrenSize);
        auto* const* arr = *reinterpret_cast<void* const* const*>(nb + off.niChildrenData);
        if (!arr || sz == 0 || sz > 16384u) return;

        auto isBSFadeNode = [&](void* ch) -> bool {
            auto** cvt = *reinterpret_cast<void***>(ch);
            if (!cvt) return false;
            using GetRttiFn_t = const void* (*)(void*);
            auto getRtti = reinterpret_cast<GetRttiFn_t>(cvt[off.niGetRttiSlot]);
            if (!getRtti) return false;
            const void* rtti = getRtti(ch);
            if (!rtti) return false;
            if (expectedFadeNodeRtti) {
                return rtti == expectedFadeNodeRtti;
            }
            const char* rttiName = *reinterpret_cast<const char* const*>(rtti);
            return rttiName != nullptr && std::strcmp(rttiName, "BSFadeNode") == 0;
        };

        if (sz >= duplicateThreshold) {
            struct NameEntry
            {
                const char* namePtr = nullptr;
                std::uint32_t count = 0;
                std::uint32_t lastIdx = 0;
            };

            constexpr int kMaxSeen = 64;
            NameEntry seen[kMaxSeen]{};
            int nSeen = 0;

            for (std::uint16_t i = 0; i < sz; ++i) {
                void* ch = arr[i];
                if (!ch || !isBSFadeNode(ch)) continue;
                const char* cname = *reinterpret_cast<const char* const*>(
                    reinterpret_cast<const std::uint8_t*>(ch) + off.niName);
                if (!cname || !cname[0]) continue;

                int found = -1;
                for (int k = 0; k < nSeen; ++k) {
                    if (seen[k].namePtr == cname) {
                        found = k;
                        break;
                    }
                }
                if (found >= 0) {
                    seen[found].count++;
                    seen[found].lastIdx = i;
                } else if (nSeen < kMaxSeen) {
                    seen[nSeen++] = { cname, 1u, i };
                }
            }

            auto** nvt = *reinterpret_cast<void***>(node);
            using DetachAt2Fn_t = void (*)(void*, std::uint32_t);
            auto detachAt2 = nvt ? reinterpret_cast<DetachAt2Fn_t>(nvt[off.niDetachChildAt2Slot]) : nullptr;

            if (detachAt2) {
                for (int k = 0; k < nSeen; ++k) {
                    if (seen[k].count < duplicateThreshold) continue;
                    std::uint64_t thisPruned = 0;
                    for (std::uint16_t i = 0; i < seen[k].lastIdx; ++i) {
                        const std::uint16_t curSz = *reinterpret_cast<const std::uint16_t*>(nb + off.niChildrenSize);
                        arr = *reinterpret_cast<void* const* const*>(nb + off.niChildrenData);
                        if (!arr || i >= curSz) break;
                        void* ch = arr[i];
                        if (!ch) continue;
                        const char* cname = *reinterpret_cast<const char* const*>(
                            reinterpret_cast<const std::uint8_t*>(ch) + off.niName);
                        if (cname != seen[k].namePtr || !isBSFadeNode(ch)) continue;
                        detachAt2(node, i);
                        ++thisPruned;
                        ++prunedOut;
                    }
                    if (logDetails && thisPruned > 0) {
                        const char* boneName = *reinterpret_cast<const char* const*>(nb + off.niName);
                        Log("[ArtObjectLeakFix] pruned %llu duplicate BSFadeNode \"%s\" under \"%s\" (kept newest 1 of %u)",
                            static_cast<unsigned long long>(thisPruned),
                            seen[k].namePtr,
                            (boneName && boneName[0]) ? boneName : "(null)",
                            seen[k].count);
                    }
                }
            }
        }

        // Re-read children array and recurse into remaining non-null children.
        sz = *reinterpret_cast<const std::uint16_t*>(nb + off.niChildrenSize);
        arr = *reinterpret_cast<void* const* const*>(nb + off.niChildrenData);
        if (!arr || sz > 16384u) return;
        for (std::uint16_t i = 0; i < sz; ++i) {
            if (arr[i]) {
                PruneDuplicateFadeNodesRec(
                    arr[i], depth + 1, duplicateThreshold, expectedFadeNodeRtti, off, prunedOut, logDetails);
            }
        }
    }

    bool InstallLoadTime(const match::PeImageView& img, const ArtLeakConfig& cfg)
    {
        g_cfg = cfg;
        if (!cfg.enabled) {
            Log("[ArtObjectLeakFix] disabled via INI (Enabled=0)");
            return false;
        }

        g_imageBase = reinterpret_cast<std::uintptr_t>(img.imageBase);
        g_match = FindAndVerifyArtLeakFix(img);

        Log("[ArtObjectLeakFix] matcher: detach=%d (mreVt=+0x%llX detach=+0x%llX art3D=+0x%X flags=+0x%X parent=+0x%X detach2=vt[0x%zX])",
            g_match.detachFound ? 1 : 0,
            static_cast<unsigned long long>(g_match.mreVtableRva),
            static_cast<unsigned long long>(g_match.mreDetachImplRva),
            g_match.offsets.mreArtObject3D,
            g_match.offsets.mreFlags,
            g_match.offsets.niParent,
            g_match.offsets.niDetachChild2Slot);

        Log("[ArtObjectLeakFix] matcher: zombie=%d (processLists=+0x%llX lockGuard=+0x%llX data=+0x%X size=+0x%X lock=+0x%X)",
            g_match.zombieFound ? 1 : 0,
            static_cast<unsigned long long>(g_match.processListsPtrRva),
            static_cast<unsigned long long>(g_match.spinLockGuardCtorRva),
            g_match.offsets.processListsData,
            g_match.offsets.processListsSize,
            g_match.offsets.processListsLock);

        Log("[ArtObjectLeakFix] matcher: drawDedup=%d (mainDraw=+0x%llX site=+0x%llX%s player=+0x%llX get3D1=vt[0x%zX] fadeRtti=+0x%llX children=+0x%X/+0x%X)",
            g_match.drawDedupFound ? 1 : 0,
            static_cast<unsigned long long>(g_match.mainDrawRva),
            static_cast<unsigned long long>(g_match.mainDrawCallSiteRva),
            g_match.usedMainDrawFallback ? " [fallback]" : "",
            static_cast<unsigned long long>(g_match.playerSingletonRva),
            g_match.offsets.playerGet3D1Slot,
            static_cast<unsigned long long>(g_match.niRttiBSFadeNodeRva),
            g_match.offsets.niChildrenData,
            g_match.offsets.niChildrenSize);

        if (cfg.detachOrphanFix) {
            if (g_match.detachFound) {
                g_detachInstalled = hook::PatchVtableSlotAtomic(
                    "ModelReferenceEffect::DetachImpl",
                    g_imageBase + g_match.mreVtableRva,
                    g_match.offsets.mreDetachSlot,
                    g_imageBase + g_match.mreDetachImplRva,
                    &Hook_MreDetachImpl,
                    g_origMreDetach,
                    true);
                Log("[ArtObjectLeakFix] Part 1 (DetachOrphanFix) installed: %d / 1", g_detachInstalled ? 1 : 0);
            } else {
                Log("[ArtObjectLeakFix] [warn] Part 1 (DetachOrphanFix) skipped: %s",
                    g_match.detachFailReason ? g_match.detachFailReason : "unmatched");
            }
        } else {
            Log("[ArtObjectLeakFix] Part 1 (DetachOrphanFix) disabled via INI");
        }

        return g_detachInstalled;
    }

    bool InstallDeferred(const ArtLeakConfig& cfg)
    {
        if (!cfg.enabled) return false;

        g_zombieEnabled = cfg.zombieMreCleanup && g_match.zombieFound;
        g_dedupEnabled = cfg.playerFadeNodeDedup && g_match.drawDedupFound;

        if (cfg.zombieMreCleanup && !g_match.zombieFound) {
            Log("[ArtObjectLeakFix] [warn] Part 2 (ZombieMRECleanup) skipped: %s",
                g_match.zombieFailReason ? g_match.zombieFailReason : "unmatched");
        }
        if (cfg.playerFadeNodeDedup && !g_match.drawDedupFound) {
            Log("[ArtObjectLeakFix] [warn] Part 3 (PlayerFadeNodeDedup) skipped: %s",
                g_match.drawDedupFailReason ? g_match.drawDedupFailReason : "unmatched");
        }

        if (!g_zombieEnabled && !g_dedupEnabled) {
            Log("[ArtObjectLeakFix] Main::Draw periodic hook not needed (Part 2 and Part 3 inactive)");
            return false;
        }
        if (g_match.mainDrawCallSiteRva == 0) {
            Log("[ArtObjectLeakFix] [warn] Main::Draw call site unavailable; Part 2/3 skipped (%s)",
                g_match.drawDedupFailReason ? g_match.drawDedupFailReason : "unmatched");
            g_zombieEnabled = false;
            g_dedupEnabled = false;
            return false;
        }

        g_mainDrawInstalled = hook::PatchCallSiteChainAtomic(
            "Main::Draw",
            g_imageBase + g_match.mainDrawCallSiteRva,
            &Hook_MainDraw,
            g_origMainDraw);

        if (!g_mainDrawInstalled) {
            g_zombieEnabled = false;
            g_dedupEnabled = false;
            Log("[ArtObjectLeakFix] [warn] Main::Draw chain install failed; Part 2/3 disabled");
            return false;
        }

        Log("[ArtObjectLeakFix] Main::Draw deferred chain installed (prev=%p in %s, zombie=%d, dedup=%d, threshold=%u, interval=%u)",
            reinterpret_cast<const void*>(g_origMainDraw),
            pe::DescribeAddressModule(reinterpret_cast<const void*>(g_origMainDraw)).c_str(),
            g_zombieEnabled ? 1 : 0,
            g_dedupEnabled ? 1 : 0,
            cfg.duplicateThreshold,
            cfg.pruneIntervalFrames);
        return true;
    }

    void ArmPostLoadPrune() noexcept
    {
        if (g_mainDrawInstalled) {
            g_pruneCountdown.store(30u, std::memory_order_relaxed);
        }
    }

    void LogSummary(const char* phase)
    {
        Log("[ArtObjectLeakFix] summary (%s): detachCalls=%llu forcedDetaches=%llu zombiesKilled=%llu fadeNodesPruned=%llu passes=%llu",
            phase ? phase : "unknown",
            static_cast<unsigned long long>(g_mreDetachCalls.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_mreForceDetached.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_mreZombiesKilled.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_fadeNodesPruned.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_maintenancePasses.load(std::memory_order_relaxed)));
    }
}  // namespace aolf
