cmake_minimum_required(VERSION 3.21)
project(ArtObjectLeakFix VERSION 1.0.0 LANGUAGES CXX)

option(AOLF_BUILD_TESTS "Build automated C++ unit and real-binary matcher tests" ON)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    # Static CRT (/MT) keeps the SKSE DLL self-contained with zero VC redistributable surprises.
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

function(aolf_apply_compiler_flags target)
    if(MSVC)
        target_compile_options(${target} PRIVATE
            /W4 /WX /permissive- /Zc:preprocessor /Zi
            $<$<CONFIG:Release>:/O2>
        )
        target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS)
        target_link_options(${target} PRIVATE
            /DEBUG
            /PDBALTPATH:%_PDB%
            $<$<CONFIG:Release>:/OPT:REF /OPT:ICF>
        )
    endif()
endfunction()

# ---- Reusable static core library (linked by both the SKSE DLL and CTest suites) ----
add_library(aolf_core STATIC
    src/art_object_leak_fix.cpp
)
target_include_directories(aolf_core PUBLIC src)
aolf_apply_compiler_flags(aolf_core)

# ---- Universal SKSE64 plugin DLL ----
add_library(ArtObjectLeakFix SHARED
    src/entry.cpp
)
target_link_libraries(ArtObjectLeakFix PRIVATE aolf_core ole32 shell32)
aolf_apply_compiler_flags(ArtObjectLeakFix)

# ---- Automated unit & real-binary matcher tests ----
if(AOLF_BUILD_TESTS)
    enable_testing()

    add_executable(test_art_object_leak_fix tests/test_art_object_leak_fix.cpp)
    target_link_libraries(test_art_object_leak_fix PRIVATE aolf_core ole32 shell32)
    aolf_apply_compiler_flags(test_art_object_leak_fix)
    add_test(NAME test_art_object_leak_fix COMMAND test_art_object_leak_fix)

    add_executable(test_binary_matcher tests/test_binary_matcher.cpp)
    target_link_libraries(test_binary_matcher PRIVATE aolf_core ole32 shell32)
    aolf_apply_compiler_flags(test_binary_matcher)
    add_test(NAME test_binary_matcher COMMAND test_binary_matcher)
endif()
