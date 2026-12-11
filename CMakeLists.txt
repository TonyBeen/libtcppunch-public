cmake_minimum_required(VERSION 3.10)
project(tcppunch VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Symbol Visibility Controls: Hide all internal symbols by default
set(CMAKE_C_VISIBILITY_PRESET hidden)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)

option(TCPPUNCH_BUILD_SHARED "Build shared library" ON)
option(TCPPUNCH_BUILD_EXAMPLES "Build example CLI tool" ON)
option(TCPPUNCH_BUILD_TESTS "Build unit tests" ON)
option(ENABLE_ASAN "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

# Enforce DWARF-4 debug format for maximum compatibility with legacy debuggers (e.g. CentOS 7 GDB 7.6)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT CMAKE_C_SIMULATE_ID STREQUAL "MSVC")
    add_compile_options(-gdwarf-4)
endif()

if(ENABLE_ASAN)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=address,undefined)
endif()

# Find threads on POSIX
if(UNIX OR ANDROID OR APPLE)
    find_package(Threads REQUIRED)
endif()

# -----------------------------------------------------------------------------
# Libevent Submodule Configuration
# -----------------------------------------------------------------------------
set(EVENT__LIBRARY_TYPE "STATIC" CACHE STRING "" FORCE)
set(EVENT__DISABLE_TESTS ON CACHE BOOL "" FORCE)
set(EVENT__DISABLE_SAMPLES ON CACHE BOOL "" FORCE)
set(EVENT__DISABLE_REGRESS ON CACHE BOOL "" FORCE)
set(EVENT__DISABLE_BENCHMARK ON CACHE BOOL "" FORCE)
set(EVENT__DISABLE_OPENSSL ON CACHE BOOL "" FORCE)

if(NOT TARGET event_core_static AND NOT TARGET event_core)
    if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/3rd/libevent/libevent_V2_1_13/CMakeLists.txt)
        add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/3rd/libevent/libevent_V2_1_13 ${CMAKE_CURRENT_BINARY_DIR}/libevent EXCLUDE_FROM_ALL)
    else()
        message(FATAL_ERROR "libevent submodule missing at 3rd/libevent/libevent_V2_1_13")
    endif()
endif()

set(EVENT_TARGET "event_core_static")
if(NOT TARGET ${EVENT_TARGET})
    set(EVENT_TARGET "event_core")
endif()

# -----------------------------------------------------------------------------
# Source and Header Definitions
# -----------------------------------------------------------------------------
set(TCPPUNCH_SOURCES
    src/log.h
    src/socket_util.c
    src/socket_util.h
    src/platform.h
    src/obfuscation.c
    src/obfuscation.h
    src/protocol.c
    src/protocol.h
    src/punch_racing.c
    src/punch_racing.h
    src/ntrs_client.c
    src/ntrs_client.h
    src/context.cpp
)

set(TCPPUNCH_HEADERS
    include/tcppunch/tcppunch.h
    include/tcppunch/export.h
)

# -----------------------------------------------------------------------------
# 1. Static Library: tcppunch
# -----------------------------------------------------------------------------
add_library(tcppunch STATIC ${TCPPUNCH_SOURCES} ${TCPPUNCH_HEADERS})
set_target_properties(tcppunch PROPERTIES
    C_VISIBILITY_PRESET hidden
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
)
target_include_directories(tcppunch PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_include_directories(tcppunch PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(tcppunch PUBLIC ${EVENT_TARGET})
if(WIN32)
    target_link_libraries(tcppunch PUBLIC ws2_32)
elseif(UNIX)
    if(CMAKE_THREAD_LIBS_INIT)
        target_link_libraries(tcppunch PUBLIC ${CMAKE_THREAD_LIBS_INIT})
    endif()
endif()

# -----------------------------------------------------------------------------
# 2. Shared Library: tcppunch_shared (optional)
# -----------------------------------------------------------------------------
if(TCPPUNCH_BUILD_SHARED)
    add_library(tcppunch_shared SHARED ${TCPPUNCH_SOURCES} ${TCPPUNCH_HEADERS})
    set_target_properties(tcppunch_shared PROPERTIES
        OUTPUT_NAME "tcppunch"
        C_VISIBILITY_PRESET hidden
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON
    )
    target_compile_definitions(tcppunch_shared PRIVATE TCPPUNCH_BUILD_SHARED)
    target_include_directories(tcppunch_shared PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    )
    target_include_directories(tcppunch_shared PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_link_libraries(tcppunch_shared PUBLIC ${EVENT_TARGET})
    if(WIN32)
        target_link_libraries(tcppunch_shared PUBLIC ws2_32)
    elseif(UNIX)
        if(CMAKE_THREAD_LIBS_INIT)
            target_link_libraries(tcppunch_shared PUBLIC ${CMAKE_THREAD_LIBS_INIT})
        endif()
        if(NOT APPLE)
            target_link_options(tcppunch_shared PRIVATE
                "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/tcppunch.map"
                "-Wl,--exclude-libs,ALL"
            )
            set_target_properties(tcppunch_shared PROPERTIES
                LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/tcppunch.map"
            )
        endif()
    endif()
endif()

# -----------------------------------------------------------------------------
# 4. Example Tool: punch_tool
# -----------------------------------------------------------------------------
if(TCPPUNCH_BUILD_EXAMPLES)
    add_executable(punch_tool
        examples/punch_tool.c
        src/socket_util.c
    )
    target_include_directories(punch_tool PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_link_libraries(punch_tool PRIVATE tcppunch)
endif()

# -----------------------------------------------------------------------------
# 5. Unit Tests: test_punch
# -----------------------------------------------------------------------------
if(TCPPUNCH_BUILD_TESTS)
    enable_testing()
    add_executable(test_punch
        test/test_punch.c
        src/protocol.c
        src/socket_util.c
        src/obfuscation.c
    )
    target_include_directories(test_punch PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    if(MSVC)
        target_compile_options(test_punch PRIVATE /UNDEBUG)
    else()
        target_compile_options(test_punch PRIVATE -UNDEBUG)
    endif()
    target_link_libraries(test_punch PRIVATE tcppunch)
    add_test(NAME test_punch COMMAND test_punch)
endif()

# -----------------------------------------------------------------------------
# Installation Rules
# -----------------------------------------------------------------------------
install(TARGETS tcppunch
    ARCHIVE DESTINATION lib
    LIBRARY DESTINATION lib
    RUNTIME DESTINATION bin
)

install(FILES ${TCPPUNCH_HEADERS} DESTINATION include/tcppunch)
