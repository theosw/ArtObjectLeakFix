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
        std::uintptr_t processListsPtr;
        std::uintptr_t spinLockGuardCtor;
        std::uintptr_t mainDraw;
        std::uintptr_t mainDrawCallSite;
        std::uintptr_t playerSingleton;
        std::uintptr_t niRttiBSFadeNode;
    };

    void VerifyFullImageAndNegativeTests(
        const char* label,
        const std::vector<std::uint8_t>& origImg,
        const aolf::match::PeImageView& view,
        const ExpectedMatch& exp)
    {
        const auto m = aolf::FindAndVerifyArtLeakFix(view);
        if (!m.detachFound) std::cerr << "  detachFail: " << (m.detachFailReason ? m.detachFailReason : "null") << "\n";
        if (!m.zombieFound) std::cerr << "  zombieFail: " << (m.zombieFailReason ? m.zombieFailReason : "null") << "\n";
        if (!m.drawDedupFound) std::cerr << "  drawDedupFail: " << (m.drawDedupFailReason ? m.drawDedupFailReason : "null") << "\n";
        EXPECT(m.detachFound);
        EXPECT(m.zombieFound);
        EXPECT(m.drawDedupFound);
        EXPECT(m.mreVtableRva == exp.mreVt);
        EXPECT(m.mreDetachImplRva == exp.mreDetach);
        EXPECT(m.processListsPtrRva == exp.processListsPtr);
        EXPECT(m.spinLockGuardCtorRva == exp.spinLockGuardCtor);
        EXPECT(m.mainDrawRva == exp.mainDraw);
        EXPECT(m.mainDrawCallSiteRva == exp.mainDrawCallSite);
        EXPECT(!m.usedMainDrawFallback);
        EXPECT(m.playerSingletonRva == exp.playerSingleton);
        EXPECT(m.niRttiBSFadeNodeRva == exp.niRttiBSFadeNode);

        // Verify dynamically extracted offsets
        EXPECT(m.offsets.mreArtObject3D == 0xC8);
        EXPECT(m.offsets.mreFlags == 0xD0);
        EXPECT(m.offsets.mreArtObject == 0xB8);
        EXPECT(m.offsets.mreTarget == 0x38);
        EXPECT(m.offsets.mreFinished == 0x40);
        EXPECT(m.offsets.mreLifetime == 0x10);
        EXPECT(m.offsets.mreAge == 0x20);
        EXPECT(m.offsets.niRefCount == 0x08);
        EXPECT(m.offsets.niParent == 0x30);
        EXPECT(m.offsets.niDeleteThisSlot == 1);
        EXPECT(m.offsets.niDetachChild2Slot == 0x38);
        EXPECT(m.offsets.niDetachChildAt2Slot == 0x3A);
        EXPECT(m.offsets.niChildrenData == 0x118);
        EXPECT(m.offsets.niChildrenSize == 0x122);
        EXPECT(m.offsets.processListsData == 0x108);
        EXPECT(m.offsets.processListsSize == 0x118);
        EXPECT(m.offsets.processListsLock == 0x120);
        EXPECT(m.offsets.playerGet3D1Slot == 0x6F);

        // Coexistence test: simulate ENB / Community Shaders / Hitch Hunter hooking Main::Draw E8 site before us.
        {
            std::vector<std::uint8_t> modImg = origImg;
            EXPECT(modImg[exp.mainDrawCallSite] == 0xE8);
            const std::int32_t outOfTextRel = 0x50000000;
            std::memcpy(modImg.data() + exp.mainDrawCallSite + 1, &outOfTextRel, 4);

            aolf::match::PeImageView modView = view;
            modView.imageBase = modImg.data();
            modView.text.data = modImg.data() + view.text.rva;
            modView.rdata.data = modImg.data() + view.rdata.rva;
            modView.data.data = modImg.data() + view.data.rva;

            const auto mCoex = aolf::FindAndVerifyArtLeakFix(modView);
            EXPECT(mCoex.detachFound);
            EXPECT(mCoex.zombieFound);
            EXPECT(mCoex.drawDedupFound);
            EXPECT(mCoex.usedMainDrawFallback);
            EXPECT(mCoex.mainDrawCallSiteRva == exp.mainDrawCallSite);
        }

        // Negative fail-closed test 1: corrupt MRE::DetachImpl -> Part 1 and Part 2 fail closed, Part 3 still succeeds.
        {
            std::vector<std::uint8_t> badImg = origImg;
            std::memset(badImg.data() + exp.mreDetach, 0x90, 0x100);
            aolf::match::PeImageView badView = view;
            badView.imageBase = badImg.data();
            badView.text.data = badImg.data() + view.text.rva;
            badView.rdata.data = badImg.data() + view.rdata.rva;
            badView.data.data = badImg.data() + view.data.rva;

            const auto mBad = aolf::FindAndVerifyArtLeakFix(badView);
            EXPECT(!mBad.detachFound);
            EXPECT(mBad.detachFailReason != nullptr);
            EXPECT(!mBad.zombieFound);
            EXPECT(mBad.drawDedupFound);
        }

        // Negative fail-closed test 2: corrupt Main::Draw body -> Part 3 fails closed, Part 1 and Part 2 still succeed.
        {
            std::vector<std::uint8_t> badImg = origImg;
            std::memset(badImg.data() + exp.mainDraw, 0x90, 0x80);
            aolf::match::PeImageView badView = view;
            badView.imageBase = badImg.data();
            badView.text.data = badImg.data() + view.text.rva;
            badView.rdata.data = badImg.data() + view.rdata.rva;
            badView.data.data = badImg.data() + view.data.rva;

            const auto mBad = aolf::FindAndVerifyArtLeakFix(badView);
            EXPECT(mBad.detachFound);
            EXPECT(mBad.zombieFound);
            EXPECT(!mBad.drawDedupFound);
            EXPECT(mBad.drawDedupFailReason != nullptr);
        }

        std::cout << "test_binary_matcher: verified FULL match + coexistence + fail-closed on " << label
                  << " (MRE::DetachImpl=+0x" << std::hex << m.mreDetachImplRva
                  << ", ProcessLists=+0x" << m.processListsPtrRva
                  << ", Main::DrawSite=+0x" << m.mainDrawCallSiteRva
                  << ", Player=+0x" << m.playerSingletonRva << std::dec << ")\n";
    }

    void TestEmptyImageFailsClosed()
    {
        aolf::match::PeImageView empty{};
        const auto m = aolf::FindAndVerifyArtLeakFix(empty);
        EXPECT(!m.detachFound);
        EXPECT(!m.zombieFound);
        EXPECT(!m.drawDedupFound);
        EXPECT(m.detachFailReason != nullptr);
        EXPECT(m.zombieFailReason != nullptr);
        EXPECT(m.drawDedupFailReason != nullptr);
    }

    void TestLocalRealBinariesIfPresent()
    {
        // 1. SE 1.5.97 (full check if unpacked .text; RTTI/vtable/pdata check if SteamStub-packed on disk)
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
                    const std::uintptr_t niVt = aolf::match::FindVtableByRtti(view, "NiNode", &ptrBase);
                    const std::uintptr_t bfVt = aolf::match::FindVtableByRtti(view, "BSFadeNode", &ptrBase);
                    const std::uintptr_t pcVt = aolf::match::FindVtableByRtti(view, "PlayerCharacter", &ptrBase);
                    EXPECT(mreVt == 0x163A640);
                    EXPECT(refVt == 0x163B590);
                    EXPECT(niVt == 0x1764D50);
                    EXPECT(bfVt == 0x184CB50);
                    EXPECT(pcVt == 0x16635E0);

                    const std::uintptr_t detachRva = aolf::match::ReadVtableSlotRva(view, mreVt, 0x3E, ptrBase);
                    const std::uintptr_t getTypeRva = aolf::match::ReadVtableSlotRva(view, mreVt, 0x2C, ptrBase);
                    const std::uintptr_t dca2Rva = aolf::match::ReadVtableSlotRva(view, niVt, 0x3A, ptrBase);
                    const std::uintptr_t get3d1Rva = aolf::match::ReadVtableSlotRva(view, pcVt, 0x6F, ptrBase);
                    EXPECT(detachRva == 0x558C00);
                    EXPECT(getTypeRva == 0x5599E0);
                    EXPECT(dca2Rva == 0xC57ED0);
                    EXPECT(get3d1Rva == 0x6A0690);

                    // If .text is unpacked (MRE::GetType == `mov eax, 9; ret`), also verify full matcher!
                    static constexpr std::uint8_t kGetType9[6] = { 0xB8, 0x09, 0x00, 0x00, 0x00, 0xC3 };
                    const bool unpacked = std::memcmp(img.data() + getTypeRva, kGetType9, sizeof(kGetType9)) == 0;
                    if (unpacked) {
                        const auto m = aolf::FindAndVerifyArtLeakFix(view);
                        EXPECT(m.detachFound);
                        EXPECT(m.zombieFound);
                        EXPECT(m.drawDedupFound);
                        std::cout << "test_binary_matcher: verified FULL unpacked SE 1.5.97 (MRE::DetachImpl=+0x"
                                  << std::hex << m.mreDetachImplRva << ", ProcessLists=+0x" << m.processListsPtrRva
                                  << ", Main::DrawSite=+0x" << m.mainDrawCallSiteRva << std::dec << ")\n";
                    } else {
                        std::cout << "test_binary_matcher: verified RTTI/vtable/.pdata on SteamStub SE 1.5.97 "
                                     "(MRE::DetachImpl=+0x" << std::hex << detachRva << std::dec << ")\n";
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
                            { 0x187EC50, 0x5C8C60, 0x20F69B0, 0x1949B0, 0x6444B0, 0x64447D, 0x31874F8, 0x332A288 });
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
                        { 0x18F95D8, 0x5D77D0, 0x219E570, 0x199FA0, 0x656E60, 0x656E2D, 0x3230778, 0x33D3C88 });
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
