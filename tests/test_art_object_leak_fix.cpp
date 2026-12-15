#include "art_object_leak_fix.h"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <iostream>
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

    // ---- Mock NiObject / NiNode / BSFadeNode / ModelReferenceEffect layouts matching ArtLeakOffsets ----
    struct MockNiRtti
    {
        const char* name = nullptr;
        const MockNiRtti* parent = nullptr;
    };

    const MockNiRtti kRttiFadeNode{ "BSFadeNode", nullptr };
    const MockNiRtti kRttiNiNode{ "NiNode", nullptr };
    const MockNiRtti kRttiTriShape{ "BSTriShape", nullptr };

    struct MockNode
    {
        void** vtable = nullptr;
        std::int32_t refCount = 1;
        std::uint32_t pad0C = 0;
        const char* name = nullptr;
        std::uint8_t pad18[0x18]{};
        MockNode* parent = nullptr;
        std::uint8_t pad38[0xE0]{};
        void** childrenData = nullptr;
        std::uint16_t capacity = 0;
        std::uint16_t childrenSize = 0;
        std::uint32_t pad124 = 0;

        // Test bookkeeping (past real NiNode fields)
        const MockNiRtti* rtti = nullptr;
        bool isNode = true;
        int deleteCalls = 0;
        int detachChild2Calls = 0;
        std::vector<void*> storage;

        void SyncChildren()
        {
            childrenData = storage.empty() ? nullptr : storage.data();
            capacity = static_cast<std::uint16_t>(storage.size());
            childrenSize = static_cast<std::uint16_t>(storage.size());
        }
    };

    static_assert(offsetof(MockNode, refCount) == 0x08);
    static_assert(offsetof(MockNode, name) == 0x10);
    static_assert(offsetof(MockNode, parent) == 0x30);
    static_assert(offsetof(MockNode, childrenData) == 0x118);
    static_assert(offsetof(MockNode, childrenSize) == 0x122);

    void MockDeleteThis(void* obj)
    {
        auto* n = static_cast<MockNode*>(obj);
        n->deleteCalls++;
    }

    const void* MockGetRtti(void* obj)
    {
        return static_cast<MockNode*>(obj)->rtti;
    }

    void* MockAsNode(void* obj)
    {
        auto* n = static_cast<MockNode*>(obj);
        return n->isNode ? n : nullptr;
    }

    void MockDetachChild2(void* parentObj, void* childObj)
    {
        auto* p = static_cast<MockNode*>(parentObj);
        auto* c = static_cast<MockNode*>(childObj);
        p->detachChild2Calls++;
        for (void*& slot : p->storage) {
            if (slot == c) {
                slot = nullptr;
                c->parent = nullptr;
                InterlockedDecrement(reinterpret_cast<volatile LONG*>(&c->refCount));
                break;
            }
        }
    }

    void MockDetachChildAt2(void* parentObj, std::uint32_t idx)
    {
        auto* p = static_cast<MockNode*>(parentObj);
        if (idx >= p->storage.size() || !p->storage[idx]) return;
        auto* c = static_cast<MockNode*>(p->storage[idx]);
        p->storage[idx] = nullptr;
        c->parent = nullptr;
        if (InterlockedDecrement(reinterpret_cast<volatile LONG*>(&c->refCount)) == 0) {
            MockDeleteThis(c);
        }
    }

    void* g_mockNodeVtable[0x40]{};

    void InitMockNodeVtable()
    {
        g_mockNodeVtable[1] = reinterpret_cast<void*>(&MockDeleteThis);
        g_mockNodeVtable[2] = reinterpret_cast<void*>(&MockGetRtti);
        g_mockNodeVtable[3] = reinterpret_cast<void*>(&MockAsNode);
        g_mockNodeVtable[0x38] = reinterpret_cast<void*>(&MockDetachChild2);
        g_mockNodeVtable[0x3A] = reinterpret_cast<void*>(&MockDetachChildAt2);
    }

    struct MockMre
    {
        void** vtable = nullptr;
        std::uint8_t pad08[0x08]{};
        float lifetime = 1.2f;
        std::uint8_t pad14[0x0C]{};
        float age = 0.0f;
        std::uint8_t pad24[0x14]{};
        std::uint32_t target = 0;
        std::uint32_t pad3C = 0;
        std::uint8_t finished = 0;
        std::uint8_t pad41[0x77]{};
        void* artObject = nullptr;
        void* padC0 = nullptr;
        void* artObject3D = nullptr;
        std::uint32_t flags = 0;
        std::uint32_t padD4 = 0;

        std::uint32_t tempEffectType = 9u;
    };

    static_assert(offsetof(MockMre, lifetime) == 0x10);
    static_assert(offsetof(MockMre, age) == 0x20);
    static_assert(offsetof(MockMre, target) == 0x38);
    static_assert(offsetof(MockMre, finished) == 0x40);
    static_assert(offsetof(MockMre, artObject) == 0xB8);
    static_assert(offsetof(MockMre, artObject3D) == 0xC8);
    static_assert(offsetof(MockMre, flags) == 0xD0);

    std::uint32_t MockMreGetType(void* obj)
    {
        return static_cast<MockMre*>(obj)->tempEffectType;
    }

    void* g_mockMreVtable[0x40]{};

    void InitMockMreVtable()
    {
        g_mockMreVtable[0x2C] = reinterpret_cast<void*>(&MockMreGetType);
    }

    // Simulates vanilla DetachImpl that properly detaches art3D.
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

    // Simulates buggy vanilla DetachImpl (flags & 1) that forgets to detach art3D from parent.
    void VanillaBuggyDetach(void* mreObj)
    {
        auto* m = static_cast<MockMre*>(mreObj);
        auto* art = static_cast<MockNode*>(m->artObject3D);
        if (!art) return;
        // Parent still holds a reference (refCount >= 1 after MRE releases its own ref).
        m->artObject3D = nullptr;
        if (InterlockedDecrement(reinterpret_cast<volatile LONG*>(&art->refCount)) == 0) {
            MockDeleteThis(art);
        }
    }

    void TestPart1DetachOrphanFix()
    {
        const aolf::ArtLeakOffsets off{};

        // Case 1: Clean vanilla detach -> no forced detach, art3D freed cleanly once.
        {
            MockNode parent{};
            parent.vtable = g_mockNodeVtable;
            MockNode art{};
            art.vtable = g_mockNodeVtable;
            art.parent = &parent;
            art.refCount = 2;  // 1 held by parent, 1 held by MRE
            parent.storage.push_back(&art);
            parent.SyncChildren();

            MockMre mre{};
            mre.vtable = g_mockMreVtable;
            mre.artObject3D = &art;

            std::atomic<std::uint64_t> calls{ 0 };
            std::atomic<std::uint64_t> forced{ 0 };
            aolf::ExecuteDetachOrphanFix(&mre, &VanillaCleanDetach, off, &calls, &forced);

            EXPECT(calls.load() == 1);
            EXPECT(forced.load() == 0);
            EXPECT(mre.artObject3D == nullptr);
            EXPECT(art.parent == nullptr);
            EXPECT(art.refCount == 0);
            EXPECT(art.deleteCalls == 1);
            EXPECT(parent.detachChild2Calls == 1);
        }

        // Case 2: Buggy vanilla detach leaves art3D attached -> hook detaches orphan and deletes cleanly.
        {
            MockNode parent{};
            parent.vtable = g_mockNodeVtable;
            MockNode art{};
            art.vtable = g_mockNodeVtable;
            art.parent = &parent;
            art.refCount = 2;  // 1 held by parent, 1 held by MRE
            parent.storage.push_back(&art);
            parent.SyncChildren();

            MockMre mre{};
            mre.vtable = g_mockMreVtable;
            mre.artObject3D = &art;
            mre.flags = 1;

            std::atomic<std::uint64_t> calls{ 0 };
            std::atomic<std::uint64_t> forced{ 0 };
            aolf::ExecuteDetachOrphanFix(&mre, &VanillaBuggyDetach, off, &calls, &forced);

            EXPECT(calls.load() == 1);
            EXPECT(forced.load() == 1);
            EXPECT(mre.artObject3D == nullptr);
            EXPECT(art.parent == nullptr);
            EXPECT(parent.storage[0] == nullptr);
            EXPECT(art.refCount == 0);
            EXPECT(art.deleteCalls == 1);
            EXPECT(parent.detachChild2Calls == 1);
        }

        // Case 3: External holder retains a ref -> orphan detached, NOT prematurely deleted.
        {
            MockNode parent{};
            parent.vtable = g_mockNodeVtable;
            MockNode art{};
            art.vtable = g_mockNodeVtable;
            art.parent = &parent;
            art.refCount = 3;  // parent + MRE + external
            parent.storage.push_back(&art);
            parent.SyncChildren();

            MockMre mre{};
            mre.vtable = g_mockMreVtable;
            mre.artObject3D = &art;

            std::atomic<std::uint64_t> calls{ 0 };
            std::atomic<std::uint64_t> forced{ 0 };
            aolf::ExecuteDetachOrphanFix(&mre, &VanillaBuggyDetach, off, &calls, &forced);

            EXPECT(forced.load() == 1);
            EXPECT(art.parent == nullptr);
            EXPECT(art.refCount == 1);
            EXPECT(art.deleteCalls == 0);
        }

        // Case 4: Null artObject3D -> no crash, no forced detach.
        {
            MockMre mre{};
            mre.vtable = g_mockMreVtable;
            mre.artObject3D = nullptr;
            std::atomic<std::uint64_t> calls{ 0 };
            std::atomic<std::uint64_t> forced{ 0 };
            aolf::ExecuteDetachOrphanFix(&mre, &VanillaBuggyDetach, off, &calls, &forced);
            EXPECT(calls.load() == 1);
            EXPECT(forced.load() == 0);
        }
    }

    void TestPart2ZombieMreCleanup()
    {
        const aolf::ArtLeakOffsets off{};
        int artA = 1;
        int artB = 2;

        // 6 leaked copies of (target=0x14, artA)
        // 3 legitimate copies of (target=0x14, artB) -> below threshold=4, must stay untouched
        // 2 copies of non-kRefModel (type=7) -> must stay untouched
        // 1 already-finished copy of (target=0x14, artA) -> must not be double-counted
        std::vector<MockMre> pool(12);
        std::vector<void*> entries;

        for (int i = 0; i < 6; ++i) {
            pool[i].vtable = g_mockMreVtable;
            pool[i].target = 0x14;
            pool[i].artObject = &artA;
            pool[i].lifetime = 1.2f;
            pool[i].age = 0.5f;
            entries.push_back(&pool[i]);
        }
        // Already finished copy (should be ignored)
        pool[6].vtable = g_mockMreVtable;
        pool[6].target = 0x14;
        pool[6].artObject = &artA;
        pool[6].finished = 1;
        pool[6].flags = 8;
        entries.push_back(&pool[6]);

        // 3 copies of artB (below threshold 4 -> safe for dual-wield / dual-cast)
        for (int i = 7; i < 10; ++i) {
            pool[i].vtable = g_mockMreVtable;
            pool[i].target = 0x14;
            pool[i].artObject = &artB;
            pool[i].lifetime = -1.0f;
            entries.push_back(&pool[i]);
        }
        // Non-kRefModel entries
        for (int i = 10; i < 12; ++i) {
            pool[i].vtable = g_mockMreVtable;
            pool[i].tempEffectType = 7;
            pool[i].target = 0x14;
            pool[i].artObject = &artA;
            entries.push_back(&pool[i]);
        }
        entries.push_back(nullptr);

        const std::uint64_t killed = aolf::MarkDuplicateZombieMREs(
            entries.data(), static_cast<std::uint32_t>(entries.size()), 4u, off, false);

        EXPECT(killed == 5);
        for (int i = 0; i < 5; ++i) {
            EXPECT(pool[i].finished == 1);
            EXPECT((pool[i].flags & 8u) != 0);
            EXPECT(pool[i].lifetime == 0.0f);
            EXPECT(pool[i].age == 9999.0f);
        }
        // Newest copy (index 5) preserved alive!
        EXPECT(pool[5].finished == 0);
        EXPECT((pool[5].flags & 8u) == 0);
        EXPECT(pool[5].lifetime == 1.2f);

        // artB copies (3 < threshold 4) untouched!
        for (int i = 7; i < 10; ++i) {
            EXPECT(pool[i].finished == 0);
            EXPECT(pool[i].lifetime == -1.0f);
        }
        // Non-kRefModel untouched!
        for (int i = 10; i < 12; ++i) {
            EXPECT(pool[i].finished == 0);
        }
    }

    void TestPart3FadeNodeDedup()
    {
        const aolf::ArtLeakOffsets off{};
        const char* kColdBreathName = "coldbreath.nif";
        const char* kOtherArtName = "spellglow.nif";
        const char* kHeadName = "NPC Head [Head]";

        MockNode root{};
        root.vtable = g_mockNodeVtable;
        root.rtti = &kRttiNiNode;
        root.name = "1stPerson";

        MockNode head{};
        head.vtable = g_mockNodeVtable;
        head.rtti = &kRttiNiNode;
        head.name = kHeadName;
        head.parent = &root;
        root.storage.push_back(&head);
        root.SyncChildren();

        // Attach 8 leaked coldbreath.nif BSFadeNodes, 3 spellglow.nif BSFadeNodes, and 5 BSTriShapes with same name.
        std::vector<MockNode> breathNodes(8);
        std::vector<MockNode> glowNodes(3);
        std::vector<MockNode> shapes(5);

        for (auto& n : breathNodes) {
            n.vtable = g_mockNodeVtable;
            n.rtti = &kRttiFadeNode;
            n.name = kColdBreathName;
            n.parent = &head;
            n.refCount = 1;
            head.storage.push_back(&n);
        }
        for (auto& n : glowNodes) {
            n.vtable = g_mockNodeVtable;
            n.rtti = &kRttiFadeNode;
            n.name = kOtherArtName;
            n.parent = &head;
            n.refCount = 1;
            head.storage.push_back(&n);
        }
        for (auto& s : shapes) {
            s.vtable = g_mockNodeVtable;
            s.rtti = &kRttiTriShape;
            s.isNode = false;
            s.name = kColdBreathName;  // same name, NOT a BSFadeNode -> must never be pruned
            s.parent = &head;
            s.refCount = 1;
            head.storage.push_back(&s);
        }
        head.SyncChildren();

        std::uint64_t pruned = 0;
        aolf::PruneDuplicateFadeNodesRec(&root, 0, 4u, &kRttiFadeNode, off, pruned, false);

        EXPECT(pruned == 7);
        for (int i = 0; i < 7; ++i) {
            EXPECT(breathNodes[i].parent == nullptr);
            EXPECT(breathNodes[i].deleteCalls == 1);
        }
        // Newest coldbreath.nif kept alive
        EXPECT(breathNodes[7].parent == &head);
        EXPECT(breathNodes[7].deleteCalls == 0);
        // 3 spellglow.nif (< threshold 4) kept alive
        for (const auto& n : glowNodes) {
            EXPECT(n.parent == &head);
            EXPECT(n.deleteCalls == 0);
        }
        // 5 non-BSFadeNode shapes untouched
        for (const auto& s : shapes) {
            EXPECT(s.parent == &head);
            EXPECT(s.deleteCalls == 0);
        }

        // Second pass should prune 0 (idempotent).
        std::uint64_t pruned2 = 0;
        aolf::PruneDuplicateFadeNodesRec(&root, 0, 4u, nullptr, off, pruned2, false);
        EXPECT(pruned2 == 0);
    }
}  // namespace

int main()
{
    InitMockNodeVtable();
    InitMockMreVtable();

    TestPart1DetachOrphanFix();
    TestPart2ZombieMreCleanup();
    TestPart3FadeNodeDedup();

    if (g_failures == 0) {
        std::cout << "test_art_object_leak_fix: ALL PASSED\n";
        return 0;
    }
    std::cerr << "test_art_object_leak_fix: " << g_failures << " FAILED\n";
    return 1;
}
