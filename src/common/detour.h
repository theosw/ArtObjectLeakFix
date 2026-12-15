#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "logger.h"
#include "matcher_utils.h"
#include "pe_utils.h"
#include "skse_abi.h"

#include <atomic>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <vector>

namespace aolf::hook
{
    class TrampolinePool
    {
    public:
        void Initialize(const skse::SKSEInterface* skse)
        {
            std::lock_guard lock(m_mutex);
            if (!skse) return;
            m_handle = skse->GetPluginHandle();
            m_tramp = static_cast<skse::SKSETrampolineInterface*>(
                skse->QueryInterface(skse::kInterface_Trampoline));
        }

        // Allocates executable memory within +/-2 GiB of nearAddr for rel32 branches.
        std::uint8_t* AllocNear(std::uintptr_t nearAddr, std::size_t size)
        {
            if (size == 0) return nullptr;
            const std::size_t aligned = (size + 15u) & ~std::size_t{ 15u };

            std::lock_guard lock(m_mutex);

            if (m_tramp && m_tramp->AllocateFromBranchPool) {
                auto* p = static_cast<std::uint8_t*>(m_tramp->AllocateFromBranchPool(m_handle, aligned));
                if (p) {
                    const std::intptr_t d =
                        reinterpret_cast<std::intptr_t>(p) - static_cast<std::intptr_t>(nearAddr);
                    if (d >= INT32_MIN + 0x1000 && d <= INT32_MAX - 0x1000) {
                        return p;
                    }
                }
            }

            for (auto& slab : m_slabs) {
                if (slab.used + aligned > slab.size) continue;
                std::uint8_t* cand = slab.base + slab.used;
                const std::intptr_t d =
                    reinterpret_cast<std::intptr_t>(cand) - static_cast<std::intptr_t>(nearAddr);
                if (d >= INT32_MIN + 0x1000 && d <= INT32_MAX - 0x1000) {
                    slab.used += aligned;
                    return cand;
                }
            }

            constexpr std::size_t kSlabSize = 65536;
            const std::uintptr_t lo =
                (nearAddr > 0x70000000ull) ? (nearAddr - 0x70000000ull) : 0x10000ull;
            const std::uintptr_t hi = nearAddr + 0x70000000ull;

            auto tryAllocRange = [&](std::uintptr_t start, std::uintptr_t end) -> std::uint8_t* {
                std::uintptr_t cur = (start + 0xFFFFull) & ~std::uintptr_t{ 0xFFFFull };
                while (cur < end) {
                    MEMORY_BASIC_INFORMATION mbi{};
                    if (VirtualQuery(reinterpret_cast<const void*>(cur), &mbi, sizeof(mbi)) == 0) break;
                    const std::uintptr_t regionEnd =
                        reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
                    if (mbi.State == MEM_FREE && mbi.RegionSize >= kSlabSize) {
                        const std::uintptr_t base =
                            (std::max(cur, reinterpret_cast<std::uintptr_t>(mbi.BaseAddress)) + 0xFFFFull) &
                            ~std::uintptr_t{ 0xFFFFull };
                        if (base + kSlabSize <= regionEnd) {
                            void* mem = VirtualAlloc(
                                reinterpret_cast<void*>(base), kSlabSize,
                                MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                            if (mem) {
                                auto* b = static_cast<std::uint8_t*>(mem);
                                m_slabs.push_back({ b, kSlabSize, aligned });
                                return b;
                            }
                        }
                    }
                    if (regionEnd <= cur) break;
                    cur = (regionEnd + 0xFFFFull) & ~std::uintptr_t{ 0xFFFFull };
                }
                return nullptr;
            };

            if (auto* p = tryAllocRange(nearAddr, hi)) return p;
            return tryAllocRange(lo, nearAddr);
        }

        std::uint8_t* WriteAbsJumpStub(std::uintptr_t nearAddr, const void* targetFn)
        {
            std::uint8_t* stub = AllocNear(nearAddr, 14);
            if (!stub) return nullptr;
            WriteAbsJump(stub, reinterpret_cast<std::uintptr_t>(targetFn));
            FlushInstructionCache(GetCurrentProcess(), stub, 14);
            return stub;
        }

        static void WriteAbsJump(std::uint8_t* dst, std::uintptr_t targetAddr) noexcept
        {
            static constexpr std::uint8_t kJmp[6] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
            std::memcpy(dst, kJmp, 6);
            std::memcpy(dst + 6, &targetAddr, 8);
        }

    private:
        struct Slab
        {
            std::uint8_t* base = nullptr;
            std::size_t size = 0;
            std::size_t used = 0;
        };

        std::mutex m_mutex;
        skse::PluginHandle m_handle = 0;
        skse::SKSETrampolineInterface* m_tramp = nullptr;
        std::vector<Slab> m_slabs;
    };

    inline TrampolinePool& GlobalPool()
    {
        // Intentionally leaked singleton so ExitProcess never destroys live trampoline metadata.
        static auto* pool = new TrampolinePool();
        return *pool;
    }

    // Atomically chains a 5-byte E8 call site even if another plugin already hooked the call site.
    // Preserves ENB, Community Shaders, ReShade, SPS, Hitch Hunter, and other Main::Draw hooks.
    template <class FnT>
    bool PatchCallSiteChainAtomic(const char* label, std::uintptr_t callSiteAddr, FnT hookFn, FnT& outPrevTarget)
    {
        outPrevTarget = nullptr;
        auto* site = reinterpret_cast<std::uint8_t*>(callSiteAddr);
        if (site[0] != 0xE8) {
            Log("[Detour] %s: call site 0x%llX is not E8 (got 0x%02X)",
                label, static_cast<unsigned long long>(callSiteAddr), site[0]);
            return false;
        }
        const std::uintptr_t prevTarget = match::DecodeRel32(callSiteAddr + 5, site + 1);
        std::uint8_t* stub = GlobalPool().WriteAbsJumpStub(callSiteAddr, reinterpret_cast<const void*>(hookFn));
        if (!stub) {
            Log("[Detour] %s: branch stub allocation failed", label);
            return false;
        }
        const std::intptr_t delta =
            reinterpret_cast<std::intptr_t>(stub) - static_cast<std::intptr_t>(callSiteAddr + 5);
        if (delta < INT32_MIN || delta > INT32_MAX) {
            Log("[Detour] %s: branch stub out of rel32 range", label);
            return false;
        }

        outPrevTarget = reinterpret_cast<FnT>(prevTarget);
        std::atomic_thread_fence(std::memory_order_release);

        DWORD oldProtect = 0;
        if (!VirtualProtect(site, 8, PAGE_EXECUTE_READWRITE, &oldProtect)) {
            outPrevTarget = nullptr;
            Log("[Detour] %s: VirtualProtect failed (%lu)", label, GetLastError());
            return false;
        }

        std::uint8_t patch8[8]{};
        std::memcpy(patch8, site, 8);
        const auto rel32 = static_cast<std::int32_t>(delta);
        std::memcpy(patch8 + 1, &rel32, sizeof(rel32));

        LONGLONG oldQ = 0;
        LONGLONG newQ = 0;
        std::memcpy(&oldQ, site, 8);
        std::memcpy(&newQ, patch8, 8);
        const LONGLONG prev = InterlockedCompareExchange64(reinterpret_cast<volatile LONGLONG*>(site), newQ, oldQ);

        DWORD ignored = 0;
        VirtualProtect(site, 8, oldProtect, &ignored);
        FlushInstructionCache(GetCurrentProcess(), site, 8);

        if (prev != oldQ) {
            outPrevTarget = nullptr;
            Log("[Detour] %s: concurrent modification detected during call-site patch", label);
            return false;
        }
        return true;
    }

    // Atomically replaces a vtable slot via InterlockedCompareExchangePointer.
    // If another SKSE plugin already hooked the slot (e.g. FSMP/HDT-SMP) and its target belongs
    // to a loaded module, chains safely so both plugins run.
    template <class FnT>
    bool PatchVtableSlotAtomic(
        const char* label,
        std::uintptr_t vtableAddr,
        std::size_t slot,
        std::uintptr_t expectedFnAddr,
        FnT newFn,
        FnT& outOrig,
        bool allowChain = true)
    {
        outOrig = nullptr;
        auto** slotPtr = reinterpret_cast<void**>(vtableAddr) + slot;
        void* current = *slotPtr;
        void* expected = reinterpret_cast<void*>(expectedFnAddr);
        if (!current) {
            Log("[Detour] %s: vtable slot 0x%zX is null; skipping", label, slot);
            return false;
        }
        if (current == reinterpret_cast<void*>(newFn)) {
            Log("[Detour] %s: vtable slot 0x%zX already points to our hook", label, slot);
            return false;
        }
        if (current != expected) {
            if (!allowChain) {
                Log("[Detour] %s: vtable slot 0x%zX already modified (%p != %p); skipping",
                    label, slot, current, expected);
                return false;
            }
            if (!pe::IsAddressInLoadedModule(current)) {
                Log("[Detour] %s: vtable slot 0x%zX points outside loaded modules (%p); refusing to chain",
                    label, slot, current);
                return false;
            }
            Log("[Detour] %s: vtable slot 0x%zX already hooked by %s (%p); chaining safely",
                label, slot, pe::DescribeAddressModule(current).c_str(), current);
        }

        outOrig = reinterpret_cast<FnT>(current);
        std::atomic_thread_fence(std::memory_order_release);

        DWORD oldProtect = 0;
        if (!VirtualProtect(slotPtr, sizeof(void*), PAGE_READWRITE, &oldProtect)) {
            outOrig = nullptr;
            Log("[Detour] %s: VirtualProtect on vtable failed (%lu)", label, GetLastError());
            return false;
        }
        void* prev = InterlockedCompareExchangePointer(slotPtr, reinterpret_cast<void*>(newFn), current);
        DWORD ignored = 0;
        VirtualProtect(slotPtr, sizeof(void*), oldProtect, &ignored);
        if (prev != current) {
            outOrig = nullptr;
            Log("[Detour] %s: concurrent vtable modification detected", label);
            return false;
        }
        return true;
    }
}  // namespace aolf::hook
