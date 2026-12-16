#include "art_object_leak_fix.h"
#include "common/detour.h"
#include "common/skse_abi.h"

#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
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

    // ---- Mock NiAVObject / NiNode layout matching ArtLeakOffsets ----
    struct MockNode
    {
        void** vtable = nullptr;
        std::int32_t refCount = 1;
        std::uint32_t pad0C = 0;
        const char* name = nullptr;
        std::uint8_t pad18[0x18]{};
        MockNode* parent = nullptr;

        int deleteCalls = 0;
        int detachChild2Calls = 0;
        std::vector<void*> children;
    };

    static_assert(offsetof(MockNode, refCount) == 0x08);
    static_assert(offsetof(MockNode, parent) == 0x30);

    void MockDeleteThis(void* obj)
    {
        static_cast<MockNode*>(obj)->deleteCalls++;
    }

    void MockDetachChild2(void* parentObj, void* childObj)
    {
        auto* p = static_cast<MockNode*>(parentObj);
        auto* c = static_cast<MockNode*>(childObj);
        p->detachChild2Calls++;
        for (void*& slot : p->children) {
            if (slot == c) {
                slot = nullptr;
                c->parent = nullptr;
                InterlockedDecrement(reinterpret_cast<volatile LONG*>(&c->refCount));
                break;
            }
        }
    }

    void* g_mockNodeVtable[0x40]{};

    void InitMockNodeVtable()
    {
        g_mockNodeVtable[1] = reinterpret_cast<void*>(&MockDeleteThis);
        g_mockNodeVtable[0x38] = reinterpret_cast<void*>(&MockDetachChild2);
    }

    // ---- Mock controllers & ModelReferenceEffect layout matching ArtLeakOffsets ----
    void* g_mockMreVtable[0x40]{};
    void* g_mockSubMreVtable[0x40]{};
    void* g_ownedCtrlVtable[4]{};
    void* g_ownedCamCtrlVtable[4]{};
    void* g_spellCtrlVtable[4]{};

    struct MockController
    {
        void** vtable = nullptr;
    };

    struct MockMre
    {
        void** vtable = nullptr;
        std::uint8_t pad08[0x08]{};
        float lifetime = -1.0f;
        std::uint8_t pad14[0x0C]{};
        float age = 60.0f;
        std::uint8_t pad24[0x0C]{};
        void* controller = nullptr;
        std::uint32_t target = 0;
        std::uint32_t pad3C = 0;
        std::uint8_t finished = 0;
        std::uint8_t pad41[0x77]{};
        void* artObject = nullptr;
        void* hitEffectArtData = nullptr;
        void* artObject3D = nullptr;
        std::uint32_t flags = 0;
        std::uint32_t padD4 = 0;
    };

    static_assert(offsetof(MockMre, lifetime) == 0x10);
    static_assert(offsetof(MockMre, age) == 0x20);
    static_assert(offsetof(MockMre, controller) == 0x30);
    static_assert(offsetof(MockMre, target) == 0x38);
    static_assert(offsetof(MockMre, finished) == 0x40);
    static_assert(offsetof(MockMre, artObject) == 0xB8);
    static_assert(offsetof(MockMre, hitEffectArtData) == 0xC0);
    static_assert(offsetof(MockMre, artObject3D) == 0xC8);
    static_assert(offsetof(MockMre, flags) == 0xD0);

    void VanillaCleanDetach(void* mreObj)
    {
        auto* m = static_cast<MockMre*>(mreObj);
        auto* art = static_cast<MockNode*>(m->artObject3D);
        if (!art) return;
        if (art->parent) {
            MockDetachChild2(art->parent, art);
        }
        m->artObject3D = nullptr;
        if (InterlockedDecrement(reinterpret_cast<volatile LONG*>(&art->refCount)) == 0) {
            MockDeleteThis(art);
        }
    }

    void VanillaBuggyDetach(void* mreObj)
    {
        auto* m = static_cast<MockMre*>(mreObj);
        auto* art = static_cast<MockNode*>(m->artObject3D);
        if (!art) return;
        m->artObject3D = nullptr;
        if (InterlockedDecrement(reinterpret_cast<volatile LONG*>(&art->refCount)) == 0) {
            MockDeleteThis(art);
        }
    }

    void DummyHookFn(void*) {}

    aolf::StuckCleanupParams MakeDefaultParams()
    {
        aolf::StuckCleanupParams p{};
        p.mreVtable = g_mockMreVtable;
        p.ownedControllerVtable = g_ownedCtrlVtable;
        p.ownedCameraControllerVtable = g_ownedCamCtrlVtable;
        p.minDuplicates = 16;
        p.minAgeSeconds = 30.0f;
        p.dryRun = false;
        return p;
    }

    void TestPart1DetachGuard()
    {
        const aolf::ArtLeakOffsets off{};

        // Case 1: Clean vanilla detach -> no forced detach, art3D freed cleanly once.
        {
            MockNode parent{};
            parent.vtable = g_mockNodeVtable;
            MockNode art{};
            art.vtable = g_mockNodeVtable;
            art.parent = &parent;
            art.refCount = 2;
            parent.children.push_back(&art);

            MockMre mre{};
            mre.vtable = g_mockMreVtable;
            mre.artObject3D = &art;

            std::atomic<std::uint64_t> calls{ 0 };
            std::atomic<std::uint64_t> forced{ 0 };
            aolf::ExecuteDetachOrphanFix(&mre, &VanillaCleanDetach, off, &calls, &forced, false);

            EXPECT(calls.load() == 1);
            EXPECT(forced.load() == 0);
            EXPECT(mre.artObject3D == nullptr);
            EXPECT(art.parent == nullptr);
            EXPECT(art.refCount == 0);
            EXPECT(art.deleteCalls == 1);
            EXPECT(parent.detachChild2Calls == 1);
        }

        // Case 2: Vanilla detach leaves art3D attached -> guard detaches and frees cleanly.
        {
            MockNode parent{};
            parent.vtable = g_mockNodeVtable;
            MockNode art{};
            art.vtable = g_mockNodeVtable;
            art.parent = &parent;
            art.refCount = 2;
            parent.children.push_back(&art);

            MockMre mre{};
            mre.vtable = g_mockMreVtable;
            mre.artObject3D = &art;
            mre.flags = 1;

            std::atomic<std::uint64_t> calls{ 0 };
            std::atomic<std::uint64_t> forced{ 0 };
            aolf::ExecuteDetachOrphanFix(&mre, &VanillaBuggyDetach, off, &calls, &forced, false);

            EXPECT(calls.load() == 1);
            EXPECT(forced.load() == 1);
            EXPECT(art.parent == nullptr);
            EXPECT(parent.children[0] == nullptr);
            EXPECT(art.refCount == 0);
            EXPECT(art.deleteCalls == 1);
        }

        // Case 3: External holder retains a ref -> detached, not prematurely deleted.
        {
            MockNode parent{};
            parent.vtable = g_mockNodeVtable;
            MockNode art{};
            art.vtable = g_mockNodeVtable;
            art.parent = &parent;
            art.refCount = 3;
            parent.children.push_back(&art);

            MockMre mre{};
            mre.vtable = g_mockMreVtable;
            mre.artObject3D = &art;

            std::atomic<std::uint64_t> calls{ 0 };
            std::atomic<std::uint64_t> forced{ 0 };
            aolf::ExecuteDetachOrphanFix(&mre, &VanillaBuggyDetach, off, &calls, &forced, false);

            EXPECT(forced.load() == 1);
            EXPECT(art.parent == nullptr);
            EXPECT(art.refCount == 1);
            EXPECT(art.deleteCalls == 0);
        }

        // Case 4: Null artObject3D -> no crash, no forced detach.
        {
            MockMre mre{};
            mre.vtable = g_mockMreVtable;
            std::atomic<std::uint64_t> calls{ 0 };
            std::atomic<std::uint64_t> forced{ 0 };
            aolf::ExecuteDetachOrphanFix(&mre, &VanillaBuggyDetach, off, &calls, &forced, false);
            EXPECT(calls.load() == 1);
            EXPECT(forced.load() == 0);
        }
    }

    void TestVtableChainingValidation()
    {
        // Foreign VirtualAlloc'd executable stub (simulates a trampoline/thunk outside any PE module).
        void* execStub = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        EXPECT(execStub != nullptr);
        if (execStub) {
            static_cast<std::uint8_t*>(execStub)[0] = 0xC3;  // ret
            FlushInstructionCache(GetCurrentProcess(), execStub, 1);

            EXPECT(aolf::pe::IsExecutableForeignTarget(execStub, reinterpret_cast<const void*>(&DummyHookFn)));

            // PatchVtableSlotAtomic chains cleanly when slot already holds foreign executable trampoline.
            void* fakeVtable[4]{};
            fakeVtable[2] = execStub;
            aolf::MreDetachFn_t orig = nullptr;
            const bool ok = aolf::hook::PatchVtableSlotAtomic(
                "TestChain",
                reinterpret_cast<std::uintptr_t>(fakeVtable),
                2,
                0x1405C8C60ull,  // expected vanilla != current foreign stub
                &DummyHookFn,
                orig,
                true);
            EXPECT(ok);
            EXPECT(orig == reinterpret_cast<aolf::MreDetachFn_t>(execStub));
            EXPECT(fakeVtable[2] == reinterpret_cast<void*>(&DummyHookFn));

            VirtualFree(execStub, 0, MEM_RELEASE);
        }

        // Non-executable data page must be rejected by IsExecutableForeignTarget and PatchVtableSlotAtomic.
        void* dataPage = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        EXPECT(dataPage != nullptr);
        if (dataPage) {
            EXPECT(!aolf::pe::IsExecutableForeignTarget(dataPage, reinterpret_cast<const void*>(&DummyHookFn)));

            void* fakeVtable[4]{};
            fakeVtable[2] = dataPage;
            aolf::MreDetachFn_t orig = nullptr;
            const bool ok = aolf::hook::PatchVtableSlotAtomic(
                "TestRejectNonExec",
                reinterpret_cast<std::uintptr_t>(fakeVtable),
                2,
                0x1405C8C60ull,
                &DummyHookFn,
                orig,
                true);
            EXPECT(!ok);
            EXPECT(orig == nullptr);
            EXPECT(fakeVtable[2] == dataPage);

            VirtualFree(dataPage, 0, MEM_RELEASE);
        }

        // Address inside our own module must be rejected as a foreign chain target.
        EXPECT(!aolf::pe::IsExecutableForeignTarget(
            reinterpret_cast<const void*>(&VanillaCleanDetach),
            reinterpret_cast<const void*>(&DummyHookFn)));
    }

    void TestPart2PredicatesInIsolation()
    {
        const aolf::ArtLeakOffsets off{};
        const auto params = MakeDefaultParams();
        MockController ownedCtrl{ g_ownedCtrlVtable };
        MockController ownedCamCtrl{ g_ownedCamCtrlVtable };
        MockController spellCtrl{ g_spellCtrlVtable };
        int artA = 1;

        auto makePool = [&](std::size_t n) {
            std::vector<MockMre> pool(n);
            for (std::size_t i = 0; i < n; ++i) {
                pool[i].vtable = g_mockMreVtable;
                pool[i].controller = &ownedCtrl;
                pool[i].target = 0x14;
                pool[i].artObject = &artA;
                pool[i].lifetime = -1.0f;
                pool[i].age = 40.0f + static_cast<float>(i);
                pool[i].finished = 0;
                pool[i].flags = 1;
            }
            return pool;
        };

        auto ptrsOf = [](std::vector<MockMre>& pool) {
            std::vector<void*> out;
            out.reserve(pool.size());
            for (auto& m : pool) out.push_back(&m);
            return out;
        };

        // 1. Happy path: 18 stuck OwnedController copies; youngest age placed at index 3 (NOT last index!).
        //    Verifies youngest by age is kept and ONLY `finished` is written.
        {
            auto pool = makePool(18);
            pool[3].age = 31.5f;  // youngest qualifying age, NOT at end of array
            pool[17].age = 120.0f;
            auto entries = ptrsOf(pool);

            aolf::StuckGroupReport reports[4]{};
            std::size_t reportCount = 0;
            const std::uint64_t marked = aolf::MarkStuckOwnedMREs(
                entries.data(), static_cast<std::uint32_t>(entries.size()),
                params, off, reports, 4, &reportCount);

            EXPECT(marked == 17);
            EXPECT(reportCount == 1);
            EXPECT(reports[0].matchedCount == 18);
            EXPECT(reports[0].markedCount == 17);
            EXPECT(reports[0].youngestAge == 31.5f);
            EXPECT(reports[0].oldestAge == 120.0f);

            for (std::size_t i = 0; i < pool.size(); ++i) {
                if (i == 3) {
                    EXPECT(pool[i].finished == 0);
                } else {
                    EXPECT(pool[i].finished == 1);
                }
                // Only `finished` may be written; flags, lifetime, age stay untouched!
                EXPECT(pool[i].flags == 1);
                EXPECT(pool[i].lifetime == -1.0f);
            }
            EXPECT(pool[17].age == 120.0f);
        }

        // 2. OwnedCameraEffectController also qualifies.
        {
            auto pool = makePool(16);
            for (auto& m : pool) m.controller = &ownedCamCtrl;
            auto entries = ptrsOf(pool);
            EXPECT(aolf::MarkStuckOwnedMREs(entries.data(), 16, params, off, nullptr, 0, nullptr) == 15);
        }

        // 3. Wrong controller class (spell/active magic effect) -> 0 marked.
        {
            auto pool = makePool(20);
            for (auto& m : pool) m.controller = &spellCtrl;
            auto entries = ptrsOf(pool);
            aolf::DiagnosticGroupReport diag[4]{};
            std::size_t diagCount = 0;
            EXPECT(aolf::MarkStuckOwnedMREs(entries.data(), 20, params, off, nullptr, 0, nullptr, diag, 4, &diagCount) == 0);
            EXPECT(diagCount == 1);
            EXPECT(diag[0].totalActiveCount == 20);
            EXPECT(diag[0].ownedCtrlCount == 0);
            for (const auto& m : pool) EXPECT(m.finished == 0);
        }

        // 4. Null controller -> 0 marked.
        {
            auto pool = makePool(20);
            for (auto& m : pool) m.controller = nullptr;
            auto entries = ptrsOf(pool);
            EXPECT(aolf::MarkStuckOwnedMREs(entries.data(), 20, params, off, nullptr, 0, nullptr) == 0);
        }

        // 5. Finite lifetime (0.0f, 1.2f, 999.0f, NaN) -> 0 marked.
        {
            auto pool = makePool(20);
            for (std::size_t i = 0; i < 20; ++i) {
                pool[i].lifetime = (i == 0) ? 0.0f : (i == 1 ? std::numeric_limits<float>::quiet_NaN() : 1.2f);
            }
            auto entries = ptrsOf(pool);
            EXPECT(aolf::MarkStuckOwnedMREs(entries.data(), 20, params, off, nullptr, 0, nullptr) == 0);
        }

        // 6. Age below MinAgeSeconds (29.9f, 0.0f, NaN) -> 0 marked.
        {
            auto pool = makePool(20);
            for (std::size_t i = 0; i < 20; ++i) {
                pool[i].age = (i == 0) ? std::numeric_limits<float>::quiet_NaN() : 29.9f;
            }
            auto entries = ptrsOf(pool);
            EXPECT(aolf::MarkStuckOwnedMREs(entries.data(), 20, params, off, nullptr, 0, nullptr) == 0);
        }

        // 7. Count below threshold (15 < 16) -> 0 marked.
        {
            auto pool = makePool(15);
            auto entries = ptrsOf(pool);
            EXPECT(aolf::MarkStuckOwnedMREs(entries.data(), 15, params, off, nullptr, 0, nullptr) == 0);
        }

        // 8. Different targets (10 on 0x14, 10 on 0x20) -> 0 marked.
        {
            auto pool = makePool(20);
            for (std::size_t i = 10; i < 20; ++i) pool[i].target = 0x20;
            auto entries = ptrsOf(pool);
            EXPECT(aolf::MarkStuckOwnedMREs(entries.data(), 20, params, off, nullptr, 0, nullptr) == 0);
        }

        // 9. Subclass vtable (not exact ModelReferenceEffect vtable) -> 0 marked.
        {
            auto pool = makePool(20);
            for (auto& m : pool) m.vtable = g_mockSubMreVtable;
            auto entries = ptrsOf(pool);
            EXPECT(aolf::MarkStuckOwnedMREs(entries.data(), 20, params, off, nullptr, 0, nullptr) == 0);
        }

        // 10. Already ending (flags & 4) or finished (finished == 1 or flags & 8) -> ignored.
        {
            auto pool = makePool(20);
            for (std::size_t i = 0; i < 6; ++i) pool[i].flags |= 4u;  // ending -> only 14 eligible (< 16)
            auto entries = ptrsOf(pool);
            EXPECT(aolf::MarkStuckOwnedMREs(entries.data(), 20, params, off, nullptr, 0, nullptr) == 0);
        }

        // 11. DryRun reports exact count without mutating any entry.
        {
            auto pool = makePool(17);
            auto entries = ptrsOf(pool);
            auto dryParams = params;
            dryParams.dryRun = true;
            aolf::StuckGroupReport reports[2]{};
            std::size_t reportCount = 0;
            const std::uint64_t wouldMark = aolf::MarkStuckOwnedMREs(
                entries.data(), 17, dryParams, off, reports, 2, &reportCount);
            EXPECT(wouldMark == 16);
            EXPECT(reportCount == 1);
            EXPECT(reports[0].markedCount == 16);
            for (const auto& m : pool) EXPECT(m.finished == 0);
        }
    }

    void TestIniClampingAndLegacyKeys()
    {
        const auto tmpDir = std::filesystem::temp_directory_path();
        const auto iniPath = tmpDir / L"aolf_unit_test_config.ini";

        auto writeIni = [&](const char* content) {
            std::ofstream f(iniPath, std::ios::binary | std::ios::trunc);
            f << content;
        };

        // 1. Missing INI -> safe defaults.
        std::filesystem::remove(iniPath);
        {
            const auto cfg = aolf::LoadConfigFromIni(iniPath.wstring(), false);
            EXPECT(cfg.enabled);
            EXPECT(cfg.detachGuard);
            EXPECT(cfg.stuckEffectCleanup);
            EXPECT(!cfg.dryRun);
            EXPECT(cfg.minDuplicates == 16);
            EXPECT(cfg.minAgeSeconds == 30);
            EXPECT(cfg.intervalSeconds == 30);
        }

        // 2. Negative, garbage, and overflow values fall back to safe defaults (never wrap to floors).
        writeIni(
            "[StuckEffectCleanup]\n"
            "MinDuplicates=-1\n"
            "MinAgeSeconds=999999999999999999999999\n"
            "IntervalSeconds=15sec\n");
        {
            const auto cfg = aolf::LoadConfigFromIni(iniPath.wstring(), false);
            EXPECT(cfg.minDuplicates == 16);
            EXPECT(cfg.minAgeSeconds == 30);
            EXPECT(cfg.intervalSeconds == 30);
        }

        // 3. Valid small positive values clamp cleanly to floors (4, 5, 5).
        writeIni(
            "[StuckEffectCleanup]\n"
            "DryRun=1\n"
            "MinDuplicates=1\n"
            "MinAgeSeconds=2\n"
            "IntervalSeconds=0\n");
        {
            const auto cfg = aolf::LoadConfigFromIni(iniPath.wstring(), false);
            EXPECT(cfg.dryRun);
            EXPECT(cfg.minDuplicates == 4);
            EXPECT(cfg.minAgeSeconds == 5);
            EXPECT(cfg.intervalSeconds == 5);
        }

        // 4. Legacy 1.0.0 INI: disable-only keys disable; DuplicateThreshold=2 / PruneIntervalFrames=32 cannot loosen defaults.
        writeIni(
            "[General]\n"
            "Enabled=1\n"
            "DetachOrphanFix=0\n"
            "ZombieMRECleanup=0\n"
            "PlayerFadeNodeDedup=1\n"
            "DuplicateThreshold=2\n"
            "PruneIntervalFrames=32\n");
        {
            const auto cfg = aolf::LoadConfigFromIni(iniPath.wstring(), false);
            EXPECT(cfg.enabled);
            EXPECT(!cfg.detachGuard);
            EXPECT(!cfg.stuckEffectCleanup);
            EXPECT(cfg.minDuplicates == 16);
            EXPECT(cfg.minAgeSeconds == 30);
            EXPECT(cfg.intervalSeconds == 30);
        }

        // 5. Explicit new keys override legacy disable keys.
        writeIni(
            "[General]\n"
            "DetachOrphanFix=0\n"
            "DetachGuard=1\n"
            "ZombieMRECleanup=0\n"
            "[StuckEffectCleanup]\n"
            "Enabled=1\n");
        {
            const auto cfg = aolf::LoadConfigFromIni(iniPath.wstring(), false);
            EXPECT(cfg.detachGuard);
            EXPECT(cfg.stuckEffectCleanup);
        }

        std::filesystem::remove(iniPath);
    }

    // Verifies TaskDelegate vtable slot order matches SKSE64 (vt[0] == Run, vt[1] == Dispose, no virtual dtor).
    void TestTaskDelegateAbi()
    {
        struct TestTask final : public aolf::skse::TaskDelegate
        {
            int* runCount;
            int* disposeCount;
            TestTask(int* r, int* d) : runCount(r), disposeCount(d) {}
            void Run() override { (*runCount)++; }
            void Dispose() override { (*disposeCount)++; }
        };

        int runs = 0;
        int disposes = 0;
        TestTask task(&runs, &disposes);
        auto** vt = *reinterpret_cast<void***>(&task);
        using Fn_t = void (*)(void*);
        reinterpret_cast<Fn_t>(vt[0])(&task);
        reinterpret_cast<Fn_t>(vt[1])(&task);
        EXPECT(runs == 1);
        EXPECT(disposes == 1);
    }
}  // namespace

int main()
{
    InitMockNodeVtable();

    TestPart1DetachGuard();
    TestVtableChainingValidation();
    TestPart2PredicatesInIsolation();
    TestIniClampingAndLegacyKeys();
    TestTaskDelegateAbi();

    if (g_failures == 0) {
        std::cout << "test_art_object_leak_fix: ALL PASSED\n";
        return 0;
    }
    std::cerr << "test_art_object_leak_fix: " << g_failures << " FAILED\n";
    return 1;
}
