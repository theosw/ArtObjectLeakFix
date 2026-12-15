# Art Object Leak Fix

Skyrim has an engine bug where temporary 3D art objects never detach from actor skeletons when they expire. Mods that play short-lived art objects frequently, like Cold Breath NG, trigger it repeatedly until hundreds or thousands of dead particle nodes pile up on your character and in `ProcessLists`.

I caught this while profiling a LoreRim save. The player's 1st-person head bone had 1,154 copies of `coldbreath.nif` stuck to it, adding over 5,700 scene nodes and 10,200 active `NiTimeController`s. That leak alone cost 3.7 to 4.2 ms per frame in Whiterun and Dragonsreach.

`ArtObjectLeakFix.dll` fixes the engine bug and cleans up existing saves. One DLL works on Skyrim SE 1.5.97, AE 1.6.x, and AE 1.7.x, both Steam and GOG. It needs no Address Library, no CommonLib, no ESP, and no scripts, and it writes nothing to your save.

## What it does

- **Stops new leaks.** Hooks `ModelReferenceEffect::DetachImpl` and checks if `artObject3D` still has a parent node after vanilla teardown runs. When the engine leaves it attached, the hook detaches it cleanly. Because every `ModelReferenceEffect` goes through `DetachImpl`, this covers player 1st-person, player 3rd-person, and NPCs. Active spells and persistent effects never trigger `DetachImpl`, so they stay untouched.
- **Clears zombie effects in `ProcessLists`.** Locks `ProcessLists` with Skyrim's own `BSSpinLock`, finds duplicate active `ModelReferenceEffect` entries for the same actor and art object, and marks the older copies finished so the engine removes them normally. The newest copy stays alive.
- **Cleans existing saves.** Hooks `Main::Draw` at `kDataLoaded` and prunes duplicate `BSFadeNode` orphans already sitting on the player skeleton, keeping the newest one. An extra pass runs 30 frames after loading a save so old leaks clear right away.

On that LoreRim AE 1.6.1170 save, the first pass pruned 1,153 leaked `TFXManBreathBubblesFast` nodes under `NPC Head [Head]` and marked 1,381 zombie `ModelReferenceEffect`s finished. Across 11 minutes of play, save loading, and saving, it logged 0 crashes and produced a clean save.

## Configuration

`Data\SKSE\Plugins\ArtObjectLeakFix.ini` is optional. Defaults:

```ini
[General]
Enabled=1
DetachOrphanFix=1
ZombieMRECleanup=1
PlayerFadeNodeDedup=1
DuplicateThreshold=4
PruneIntervalFrames=256
```

`DuplicateThreshold` defaults to 4, minimum 2, so dual-wield and dual-cast effects using the same art object stay untouched. `PruneIntervalFrames` defaults to 256, minimum 32.

Logs go to `Documents\My Games\Skyrim Special Edition\SKSE\ArtObjectLeakFix.log`, or `Skyrim Special Edition GOG` on GOG.

## Compatibility

The plugin resolves every address, vtable slot, and struct offset from `SkyrimSE.exe` at load time and disables only an affected part if a future update changes something. It chains onto existing hooks for both `ModelReferenceEffect::DetachImpl` and `Main::Draw`, so it works alongside ENB, Community Shaders, ReShade, Shadow Boost, SPS, Hitch Hunter, FSMP, and Cold Breath NG.

## Building and testing

Requires Visual Studio 2022, x64 C++20, and CMake 3.21+.

```powershell
.\build.ps1
.\package.ps1
```

Optional real-binary matcher tests read paths from `AOLF_TEST_EXE_1597`, `AOLF_TEST_EXE_161170`, `AOLF_TEST_DUMP_DIR_161170`, and `AOLF_TEST_EXE_17104`.

## License

MIT License. See `LICENSE`.
