# Art Object Leak Fix

Cleanup and detach-guard SKSE64 plugin for Skyrim Special Edition and Anniversary Edition.

If your save has hundreds or thousands of stacked breath or bubble art objects from older versions of Cold Breath NG or Underwater Bubbles, updating to Cold Breath NG 4.1 and Underwater Bubbles 2.2 is the proper fix. Both mods added retroactive save cleanup on November 4, 2026.

This plugin is for saves and pinned modlists that cannot update those mods yet, such as LoreRim 5.0.4.3. It requires no Address Library, no CommonLib, no ESP, and no scripts, and it writes nothing to your save.

## What it does

- **StuckEffectCleanup.** Runs on the main game thread through the SKSE `TaskInterface` on a timer and after loading a save, with no `.text` code patches and no `Main::Draw` hook. It acquires Skyrim's own `ProcessLists` `BSSpinLock`, scans active `ModelReferenceEffect` entries, and targets only script or plugin-instantiated infinite effects owned by `OwnedController` or `OwnedCameraEffectController` that have `lifetime < 0`, age at least 30 seconds, and at least 16 identical copies on the same actor. Older copies have only `finished = 1` set so the engine runs its normal shutdown, keeping the youngest copy alive. Spells, enchantments, cloaks, and combat-hit visuals use different controller classes and are excluded by construction.
- **DetachGuard.** Installs a vtable hook on `ModelReferenceEffect::DetachImpl` at `kPostLoad`, chaining cleanly onto any earlier hook such as Light Placer. If `artObject3D` still has a parent node after vanilla teardown runs, the guard detaches it cleanly. This guard has not been observed to fire in live testing so far, with 0 forced detaches across 5,437 calls in 1.0.0 sessions, and stays in place as a low-overhead safety net.

Version 1.0.1 removed `PlayerFadeNodeDedup` and the `Main::Draw` hook after code review showed skeleton-node deduplication could strip meshes from mods like Immersive Equipment Displays or Simple Dual Sheath and bypass Light Placer teardown.

## Configuration

`Data\SKSE\Plugins\ArtObjectLeakFix.ini` is optional. Defaults:

```ini
[General]
Enabled=1
DetachGuard=1

[StuckEffectCleanup]
Enabled=1
DryRun=0
MinDuplicates=16
MinAgeSeconds=30
IntervalSeconds=30
```

Minimum enforced floors are `MinDuplicates=4`, `MinAgeSeconds=5`, and `IntervalSeconds=5`. Invalid or negative values fall back to defaults. Legacy 1.0.0 keys can only disable features and cannot loosen 1.0.1 thresholds. Set `DryRun=1` to log matching groups without modifying effects.

Logs go to `Documents\My Games\Skyrim Special Edition\SKSE\ArtObjectLeakFix.log`, or `Skyrim Special Edition GOG` on GOG.

## Compatibility and verification

The plugin uses no Address Library and no hardcoded executable RVAs. Runtime addresses, controller vtables, and `ModelReferenceEffect` and `ProcessLists` offsets are extracted and cross-checked from `SkyrimSE.exe` at load time, and Part 1 and Part 2 fail closed independently if an update changes something. Because 1.0.1 patches no `.text` instructions and does not hook `Main::Draw`, it does not conflict with ENB, Community Shaders, ReShade, upscalers, or frame-generation mods.

Verification status:

- **AE 1.6.1170 and AE 1.7.104.** Full structural matcher, foreign-slot chaining, and decoupled fail-closed tests pass against unpacked real binaries.
- **SE 1.5.97.** RTTI, vtables, and `.pdata` anchors match on a SteamStub binary, but decrypted SE 1.5.97 `.text` matching has not yet been verified locally.

## Building and testing

Requires Visual Studio 2022, x64 C++20, and CMake 3.21+.

```powershell
.\build.ps1
.\package.ps1
```

Optional real-binary matcher tests read paths from `AOLF_TEST_EXE_1597`, `AOLF_TEST_EXE_161170`, `AOLF_TEST_DUMP_DIR_161170`, and `AOLF_TEST_EXE_17104`.

## Credits

Thanks to Yuof for reading the 1.0.0 source and flagging the Cold Breath NG 4.1 and Underwater Bubbles 2.2 upstream fixes, the `PlayerFadeNodeDedup` and `ZombieMRECleanup` false-positive risks, and the dead vtable-chaining check.

## License

MIT License. See `LICENSE`.
