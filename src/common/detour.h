#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "logger.h"
#include "pe_utils.h"

#include <atomic>
#include <cstddef>
#include <cstdint>

namespace aolf::hook
{
    // Atomically replaces a vtable slot via InterlockedCompareExchangePointer.
    // Re-reads the live slot at install time so load-time hooks installed by earlier DLLs
    // (including dynamic trampolines/thunks in committed executable memory) chain safely.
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
        void* newPtr = reinterpret_cast<void*>(newFn);
        if (!current) {
            Log("[Detour] %s: vtable slot 0x%zX is null; skipping", label, slot);
            return false;
        }
        if (current == newPtr) {
            Log("[Detour] %s: vtable slot 0x%zX already points to our hook", label, slot);
            return false;
        }
        if (current != expected) {
            if (!allowChain) {
                Log("[Detour] %s: vtable slot 0x%zX already modified (%p != %p); skipping",
                    label, slot, current, expected);
                return false;
            }
            if (!pe::IsExecutableForeignTarget(current, newPtr)) {
                Log("[Detour] %s: vtable slot 0x%zX target %p is not committed executable foreign code; refusing to chain",
                    label, slot, current);
                return false;
            }
            const std::string modName = pe::DescribeAddressModule(current);
            Log("[Detour] %s: vtable slot 0x%zX already hooked by %s (%p); chaining",
                label, slot, (modName == "<unknown>") ? "<dynamic/trampoline>" : modName.c_str(), current);
        }

        outOrig = reinterpret_cast<FnT>(current);
        std::atomic_thread_fence(std::memory_order_release);

        DWORD oldProtect = 0;
        if (!VirtualProtect(slotPtr, sizeof(void*), PAGE_READWRITE, &oldProtect)) {
            outOrig = nullptr;
            Log("[Detour] %s: VirtualProtect on vtable failed (%lu)", label, GetLastError());
            return false;
        }
        void* prev = InterlockedCompareExchangePointer(slotPtr, newPtr, current);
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
