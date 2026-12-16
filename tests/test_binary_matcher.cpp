#include "art_object_leak_fix.h"
#include "common/matcher_utils.h"
#include "common/pe_utils.h"

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace
{
    int g_failures = 0;

    void Check(bool cond, const char* expr, int line)
    {
        if (!cond) {
            std::cerr << "FAIL line " << line << ": " << expr << "\n";
            ++g_failures;
        }
    }
#define EXPECT(x) Check((x), #x, __LINE__)

    std::vector<std::uint8_t> LoadPeVirtualImage(const std::filesystem::path& path)
    {
        std::ifstream f(path, std::ios::binary);
        if (!f) return {};
        std::vector<std::uint8_t> raw((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        if (raw.size() < sizeof(IMAGE_DOS_HEADER)) return {};
        const auto* nt = aolf::pe::GetNtHeaders(raw.data());
        if (!nt) return {};
        std::vector<std::uint8_t> img(nt->OptionalHeader.SizeOfImage, 0);
        const std::size_t hdrSize = nt->OptionalHeader.SizeOfHeaders < raw.size() ? nt->OptionalHeader.SizeOfHeaders : raw.size();
        std::memcpy(img.data(), raw.data(), hdrSize);
        const auto* sec = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
            if (sec->SizeOfRawData == 0 || sec->PointerToRawData >= raw.size()) continue;
            const std::size_t copyLen =
                (sec->PointerToRawData + sec->SizeOfRawData <= raw.size()) ? sec->SizeOfRawData : (raw.size() - sec->PointerToRawData);
            if (sec->VirtualAddress + copyLen <= img.size()) {
                std::memcpy(img.data() + sec->VirtualAddress, raw.data() + sec->PointerToRawData, copyLen);
            }
        }
        return img;
    }

    bool OverlayUnpackedSections161170(
        const std::filesystem::path& dumpDir,
        std::vector<std::uint8_t>& img,
        aolf::match::PeImageView& view)
    {
        auto readBin = [](const std::filesystem::path& p) -> std::vector<std::uint8_t> {
            std::ifstream f(p, std::ios::binary);
            if (!f) return {};
            return std::vector<std::uint8_t>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        };
        const auto text = readBin(dumpDir / "sky1170_text.bin");
        const auto rdata = readBin(dumpDir / "sky1170_rdata.bin");
        const auto pdataRaw = readBin(dumpDir / "sky1170_pdata.bin");
        if (text.empty() || rdata.empty() || pdataRaw.empty()) return false;

        constexpr std::uintptr_t kTextRva = 0x1000;
        constexpr std::uintptr_t kRdataRva = 0x174F000;
        if (img.size() < kRdataRva + rdata.size()) return false;
        std::memcpy(img.data() + kTextRva, text.data(), text.size());
        std::memcpy(img.data() + kRdataRva, rdata.data(), rdata.size());

        if (!aolf::match::BuildImageView(img.data(), view)) return false;
        view.text = { img.data() + kTextRva, kTextRva, text.size() };
        view.rdata = { img.data() + kRdataRva, kRdataRva, rdata.size() };
        view.pdata.clear();
        const std::size_t cnt = pdataRaw.size() / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
        const auto* tbl = reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(pdataRaw.data());
        view.pdata.reserve(cnt);
        for (std::size_t i = 0; i < cnt; ++i) {
            if (tbl[i].BeginAddress < tbl[i].EndAddress) {
                view.pdata.push_back({ tbl[i].BeginAddress, tbl[i].EndAddress });
            }
        }
        return true;
    }

    struct ExpectedMatch
    {
        std::uintptr_t mreVt;
        std::uintptr_t mreDetach;
        std::uintptr_t ownedCtrlVt;
        std::uintptr_t ownedCamCtrlVt;
        std::uintptr_t isFinished;
        std::uintptr_t processListsPtr;
        std::uintptr_t spinLockGuardCtor;
    };

    aolf::match::PeImageView RebindView(const aolf::match::PeImageView& orig, std::vector<std::uint8_t>& buf)
    {
        aolf::match::PeImageView v = orig;
        v.imageBase = buf.data();
        v.text.data = buf.data() + orig.text.rva;
        v.rdata.data = buf.data() + orig.rdata.rva;
        v.data.data = buf.data() + orig.data.rva;
        return v;
    }

    void VerifyFullImageAndNegativeTests(
        const char* label,
        const std::vector<std::uint8_t>& origImg,
        const aolf::match::PeImageView& view,
        const ExpectedMatch& exp)
    {
        const auto m = aolf::FindAndVerifyArtLeakFix(view);
        if (!m.detachFound) std::cerr << "  detachFail: " << (m.detachFailReason ? m.detachFailReason : "null") << "\n";
        if (!m.cleanupFound) std::cerr << "  cleanupFail: " << (m.cleanupFailReason ? m.cleanupFailReason : "null") << "\n";

        EXPECT(m.detachFound);
        EXPECT(!m.usedDetachSiblingFallback);
        EXPECT(m.cleanupFound);
        EXPECT(m.mreVtableRva == exp.mreVt);
        EXPECT(m.mreDetachImplRva == exp.mreDetach);
        EXPECT(m.ownedControllerVtableRva == exp.ownedCtrlVt);
        EXPECT(m.ownedCameraControllerVtableRva == exp.ownedCamCtrlVt);
        EXPECT(m.isFinishedRva == exp.isFinished);
        EXPECT(m.processListsPtrRva == exp.processListsPtr);
        EXPECT(m.spinLockGuardCtorRva == exp.spinLockGuardCtor);

        // Verify all dynamically extracted offsets.
        EXPECT(m.offsets.mreLifetime == 0x10);
        EXPECT(m.offsets.mreAge == 0x20);
        EXPECT(m.offsets.mreController == 0x30);
        EXPECT(m.offsets.mreTarget == 0x38);
        EXPECT(m.offsets.mreFinished == 0x40);
        EXPECT(m.offsets.mreArtObject == 0xB8);
        EXPECT(m.offsets.mreHitEffectArtData == 0xC0);
        EXPECT(m.offsets.mreArtObject3D == 0xC8);
        EXPECT(m.offsets.mreFlags == 0xD0);
        EXPECT(m.offsets.niRefCount == 0x08);
        EXPECT(m.offsets.niParent == 0x30);
        EXPECT(m.offsets.niDeleteThisSlot == 1);
        EXPECT(m.offsets.niDetachChild2Slot == 0x38);
        EXPECT(m.offsets.processListsData == 0x108);
        EXPECT(m.offsets.processListsSize == 0x118);
        EXPECT(m.offsets.processListsLock == 0x120);

        // Coexistence test: simulate an earlier-loading DLL hooking ModelReferenceEffect::DetachImpl (vt[0x3E]).
        // Must still recover vanilla DetachImpl via sibling-window fallback and leave Part 2 intact!
        {
            std::vector<std::uint8_t> modImg = origImg;
            const std::uint64_t foreignHookVa = 0x7FF812345678ull;
            std::memcpy(modImg.data() + exp.mreVt + 0x3E * 8u, &foreignHookVa, sizeof(foreignHookVa));
            const auto modView = RebindView(view, modImg);

            const auto mCoex = aolf::FindAndVerifyArtLeakFix(modView);
            EXPECT(mCoex.detachFound);
            EXPECT(mCoex.usedDetachSiblingFallback);
            EXPECT(mCoex.mreDetachImplRva == exp.mreDetach);
            EXPECT(mCoex.cleanupFound);
            EXPECT(mCoex.offsets.mreArtObject3D == 0xC8);
            EXPECT(mCoex.offsets.niParent == 0x30);
        }

        // Negative fail-closed test 1: foreign slot 0x3E + duplicate DetachImpl body in sibling window -> Part 1 fails closed, Part 2 succeeds.
        {
            std::vector<std::uint8_t> ambImg = origImg;
            const std::uint64_t foreignHookVa = 0x7FF812345678ull;
            std::memcpy(ambImg.data() + exp.mreVt + 0x3E * 8u, &foreignHookVa, sizeof(foreignHookVa));

            const auto* detachRng = aolf::pe::FindRuntimeFunction(view.pdata, exp.mreDetach);
            EXPECT(detachRng != nullptr);
            const std::size_t detachLen = detachRng ? (detachRng->endRva - detachRng->beginRva) : 0;

            // Find another .pdata function in the sibling window that is at least detachLen bytes long and is not Init/Update.
            std::uint64_t ptrBase = 0;
            aolf::match::FindVtableByRtti(view, "ModelReferenceEffect", &ptrBase);
            const std::uintptr_t initRva = aolf::match::ReadVtableSlotRva(view, exp.mreVt, 0x36, ptrBase);
            const std::uintptr_t updRva = aolf::match::ReadVtableSlotRva(view, exp.mreVt, 0x28, ptrBase);
            const std::uintptr_t winLo = std::min(initRva, updRva);
            const std::uintptr_t winHi = aolf::match::ReadVtableSlotRva(view, exp.mreVt, 0x2C, ptrBase);

            std::uintptr_t cloneTarget = 0;
            for (const auto& r : view.pdata) {
                if (r.beginRva <= winLo || r.beginRva >= winHi) continue;
                if (r.beginRva == exp.mreDetach || r.beginRva == initRva || r.beginRva == updRva) continue;
                const std::size_t rlen = r.endRva - r.beginRva;
                if (rlen >= detachLen && rlen <= 0x300) {
                    cloneTarget = r.beginRva;
                    break;
                }
            }
            EXPECT(cloneTarget != 0);
            if (cloneTarget != 0 && detachLen > 0) {
                std::memcpy(ambImg.data() + cloneTarget, origImg.data() + exp.mreDetach, detachLen);
                const auto ambView = RebindView(view, ambImg);
                const auto mAmb = aolf::FindAndVerifyArtLeakFix(ambView);
                EXPECT(!mAmb.detachFound);
                EXPECT(mAmb.detachFailReason != nullptr);
                EXPECT(mAmb.cleanupFound);
            }
        }

        // Negative fail-closed test 2: corrupt MRE::DetachImpl body -> Part 1 fails closed, Part 2 STILL succeeds (decoupled).
        {
            std::vector<std::uint8_t> badImg = origImg;
            std::memset(badImg.data() + exp.mreDetach, 0x90, 0x100);
            const auto badView = RebindView(view, badImg);

            const auto mBad = aolf::FindAndVerifyArtLeakFix(badView);
            EXPECT(!mBad.detachFound);
            EXPECT(mBad.detachFailReason != nullptr);
            EXPECT(mBad.cleanupFound);
        }

        // Negative fail-closed test 3: foreign MRE::Update slot (vt[0x28]) -> Part 2 fails closed, Part 1 STILL succeeds (decoupled).
        {
            std::vector<std::uint8_t> badImg = origImg;
            const std::uint64_t foreignHookVa = 0x7FF812345678ull;
            std::memcpy(badImg.data() + exp.mreVt + 0x28 * 8u, &foreignHookVa, sizeof(foreignHookVa));
            const auto badView = RebindView(view, badImg);

            const auto mBad = aolf::FindAndVerifyArtLeakFix(badView);
            EXPECT(mBad.detachFound);
            EXPECT(!mBad.cleanupFound);
            EXPECT(mBad.cleanupFailReason != nullptr);
        }

        // Negative fail-closed test 4: corrupt `mov [rcx], rdx` in BSSpinLockGuard::ctor -> Part 2 fails closed, Part 1 succeeds.
        {
            std::vector<std::uint8_t> badImg = origImg;
            std::memset(badImg.data() + exp.spinLockGuardCtor, 0x90, 0x28);
            const auto badView = RebindView(view, badImg);

            const auto mBad = aolf::FindAndVerifyArtLeakFix(badView);
            EXPECT(mBad.detachFound);
            EXPECT(!mBad.cleanupFound);
            EXPECT(mBad.cleanupFailReason != nullptr);
        }

        std::cout << "test_binary_matcher: verified FULL match + foreign-slot chaining + decoupled fail-closed on " << label
                  << " (DetachImpl=+0x" << std::hex << m.mreDetachImplRva
                  << ", OwnedCtrl=+0x" << m.ownedControllerVtableRva
                  << ", IsFinished=+0x" << m.isFinishedRva
                  << ", ProcessLists=+0x" << m.processListsPtrRva << std::dec << ")\n";
    }

    void TestEmptyImageFailsClosed()
    {
        aolf::match::PeImageView empty{};
        const auto m = aolf::FindAndVerifyArtLeakFix(empty);
        EXPECT(!m.detachFound);
        EXPECT(!m.cleanupFound);
        EXPECT(m.detachFailReason != nullptr);
        EXPECT(m.cleanupFailReason != nullptr);
    }

    void TestLocalRealBinariesIfPresent()
    {
        // 1. SE 1.5.97 (full check if decrypted .text; RTTI/vtable/.pdata check if SteamStub-encrypted on disk)
        {
            wchar_t pathBuf[32768]{};
            const DWORD len = GetEnvironmentVariableW(L"AOLF_TEST_EXE_1597", pathBuf, static_cast<DWORD>(std::size(pathBuf)));
            if (len > 0 && len < std::size(pathBuf) && std::filesystem::exists(pathBuf)) {
                const auto img = LoadPeVirtualImage(pathBuf);
                EXPECT(!img.empty());
                if (!img.empty()) {
                    aolf::match::PeImageView view{};
                    EXPECT(aolf::match::BuildImageView(img.data(), view));

                    std::uint64_t ptrBase = 0;
                    const std::uintptr_t mreVt = aolf::match::FindVtableByRtti(view, "ModelReferenceEffect", &ptrBase);
                    const std::uintptr_t refVt = aolf::match::FindVtableByRtti(view, "ReferenceEffect", &ptrBase);
                    const std::uintptr_t ownedVt = aolf::match::FindVtableByRtti(view, "OwnedController", &ptrBase);
                    const std::uintptr_t ownedCamVt = aolf::match::FindVtableByRtti(view, "OwnedCameraEffectController", &ptrBase);
                    EXPECT(mreVt == 0x163A640);
                    EXPECT(refVt == 0x163B590);
                    EXPECT(ownedVt == 0x156ADC8);
                    EXPECT(ownedCamVt == 0x156AEE8);

                    const std::uintptr_t detachRva = aolf::match::ReadVtableSlotRva(view, mreVt, 0x3E, ptrBase);
                    const std::uintptr_t getTypeRva = aolf::match::ReadVtableSlotRva(view, mreVt, 0x2C, ptrBase);
                    EXPECT(detachRva == 0x558C00);
                    EXPECT(getTypeRva == 0x5599E0);

                    static constexpr std::uint8_t kGetType9[6] = { 0xB8, 0x09, 0x00, 0x00, 0x00, 0xC3 };
                    const bool unpacked = std::memcmp(img.data() + getTypeRva, kGetType9, sizeof(kGetType9)) == 0;
                    if (unpacked) {
                        const auto m = aolf::FindAndVerifyArtLeakFix(view);
                        EXPECT(m.detachFound);
                        EXPECT(m.cleanupFound);
                        std::cout << "test_binary_matcher: verified FULL unpacked SE 1.5.97 (DetachImpl=+0x"
                                  << std::hex << m.mreDetachImplRva << ", ProcessLists=+0x" << m.processListsPtrRva
                                  << std::dec << ")\n";
                    } else {
                        std::cout << "test_binary_matcher: verified RTTI/vtable/.pdata only on SteamStub SE 1.5.97 "
                                     "(decrypted .text NOT verified; DetachImpl=+0x"
                                  << std::hex << detachRva << ", OwnedCtrl=+0x" << ownedVt << std::dec << ")\n";
                    }
                }
            } else {
                std::cout << "test_binary_matcher: SKIPPED SE 1.5.97 (set AOLF_TEST_EXE_1597 to enable)\n";
            }
        }

        // 2. AE 1.6.1170 (PE + optional unpacked section dump overlay)
        {
            wchar_t exeBuf[32768]{};
            wchar_t dumpBuf[32768]{};
            const DWORD elen = GetEnvironmentVariableW(L"AOLF_TEST_EXE_161170", exeBuf, static_cast<DWORD>(std::size(exeBuf)));
            const DWORD dlen = GetEnvironmentVariableW(L"AOLF_TEST_DUMP_DIR_161170", dumpBuf, static_cast<DWORD>(std::size(dumpBuf)));
            if (elen > 0 && elen < std::size(exeBuf) && std::filesystem::exists(exeBuf)) {
                auto img = LoadPeVirtualImage(exeBuf);
                EXPECT(!img.empty());
                if (!img.empty()) {
                    aolf::match::PeImageView view{};
                    bool hasUnpacked = false;
                    if (dlen > 0 && dlen < std::size(dumpBuf) && std::filesystem::exists(dumpBuf)) {
                        hasUnpacked = OverlayUnpackedSections161170(dumpBuf, img, view);
                        EXPECT(hasUnpacked);
                    } else {
                        EXPECT(aolf::match::BuildImageView(img.data(), view));
                        static constexpr std::uint8_t kGetType9[6] = { 0xB8, 0x09, 0x00, 0x00, 0x00, 0xC3 };
                        hasUnpacked = (img.size() > 0x5C9DA6 &&
                                       std::memcmp(img.data() + 0x5C9DA0, kGetType9, sizeof(kGetType9)) == 0);
                    }
                    if (hasUnpacked) {
                        VerifyFullImageAndNegativeTests(
                            "AE 1.6.1170", img, view,
                            { 0x187EC50, 0x5C8C60, 0x17AF4C8, 0x17AF5E8, 0x5CCB70, 0x20F69B0, 0x1949B0 });
                    }
                }
            } else {
                std::cout << "test_binary_matcher: SKIPPED AE 1.6.1170 (set AOLF_TEST_EXE_161170 [+ AOLF_TEST_DUMP_DIR_161170] to enable)\n";
            }
        }

        // 3. AE 1.7.104 (unpacked full PE on disk)
        {
            wchar_t pathBuf[32768]{};
            const DWORD len = GetEnvironmentVariableW(L"AOLF_TEST_EXE_17104", pathBuf, static_cast<DWORD>(std::size(pathBuf)));
            if (len > 0 && len < std::size(pathBuf) && std::filesystem::exists(pathBuf)) {
                const auto img = LoadPeVirtualImage(pathBuf);
                EXPECT(!img.empty());
                if (!img.empty()) {
                    aolf::match::PeImageView view{};
                    EXPECT(aolf::match::BuildImageView(img.data(), view));
                    VerifyFullImageAndNegativeTests(
                        "AE 1.7.104", img, view,
                        { 0x18F95D8, 0x5D77D0, 0x1828B08, 0x1828C28, 0x5DB6E0, 0x219E570, 0x199FA0 });
                }
            } else {
                std::cout << "test_binary_matcher: SKIPPED AE 1.7.104 (set AOLF_TEST_EXE_17104 to enable)\n";
            }
        }
    }
}  // namespace

int main()
{
    TestEmptyImageFailsClosed();
    TestLocalRealBinariesIfPresent();

    if (g_failures == 0) {
        std::cout << "test_binary_matcher: ALL PASSED\n";
        return 0;
    }
    std::cerr << "test_binary_matcher: " << g_failures << " FAILED\n";
    return 1;
}
