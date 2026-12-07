set(usrsctp_root_dir ${CMAKE_CURRENT_SOURCE_DIR}/usrsctp)
set(usrsctp_lib_dir ${usrsctp_root_dir}/usrsctplib)

# Register our component with just the ESP-specific file
idf_component_register(
    SRCS
        esp_usrsctp.c # empty file to keep the build sys happy
    INCLUDE_DIRS
        ${usrsctp_lib_dir}
        ${usrsctp_lib_dir}/netinet
        ${usrsctp_lib_dir}/netinet6
    REQUIRES
        lwip
        mbedtls
        esp_common
        pthread
        freertos
)

# Set up environment for usrsctp
if(CONFIG_IDF_TARGET STREQUAL "linux")
    set(sctp_use_lwip OFF)
    set(sctp_use_rtos OFF)
else()
    set(sctp_use_lwip ON)
    set(sctp_use_rtos ON)
endif()

# Add definitions needed by usrsctp
add_definitions(-D__Userspace__)
add_definitions(-DSCTP_PROCESS_LEVEL_LOCKS)
# Time waits on the association mutex. Contention costs no CPU, so per-task
# accounting cannot see it; this is the only way to know whether the sender and
# the receiver are blocking each other. Implemented in the fork's Sctp.c.
if(CONFIG_KVS_TRANSPORT_INSTRUMENTATION)
    add_definitions(-DSCTP_TCB_LOCK_TIMING)
endif()
add_definitions(-DSCTP_SIMPLE_ALLOCATOR)
add_definitions(-DHAVE_SYS_QUEUE_H)
add_definitions(-DHAVE_STDATOMIC_H)
# Off by default, with the rest of the instrumentation.
#
# SCTP_DEBUG does not print anything on its own -- every SCTPDBG site becomes a
# load of sctp_debug_on and a branch, and there are hundreds of them through
# packet processing. That is cheap per site and not free at 10.8 ms of usrsctp
# time per inbound packet, which is what this port actually costs. Leaving it
# on unconditionally meant every measurement of the transport was taken on a
# debug build and then described as a property of the hardware.
if(CONFIG_KVS_TRANSPORT_INSTRUMENTATION)
    add_definitions(-DSCTP_DEBUG)
endif()
add_definitions(-DESP_PLATFORM)

if(sctp_use_lwip)
    add_definitions(-DSCTP_USE_LWIP)
endif()

if(sctp_use_rtos)
    add_definitions(-DSCTP_USE_RTOS)
endif()

if(NOT CONFIG_IDF_TARGET STREQUAL "linux")
    add_definitions(-DHAVE_SCONN_LEN)
endif()

# Set up options for usrsctp
set(sctp_build_programs OFF CACHE BOOL "Build usrsctp example programs" FORCE)
set(sctp_build_shared_lib OFF CACHE BOOL "Build usrsctp as shared library" FORCE)
set(sctp_invariants OFF CACHE BOOL "Add runtime checks" FORCE)
set(sctp_inet ON CACHE BOOL "Support IPv4" FORCE)
set(sctp_inet6 OFF CACHE BOOL "Support IPv6" FORCE)
set(SCTP_USE_MBEDTLS_SHA1 ON CACHE BOOL "Build with mbedtls sha1 support" FORCE)
set(sctp_werror OFF CACHE BOOL "Treat warning as error" FORCE)

# Create a custom FindMbedTLS.cmake in the CMAKE_MODULE_PATH
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/FindMbedTLS.cmake" "
# Custom FindMbedTLS.cmake for ESP-IDF
set(MBEDTLS_FOUND TRUE)
set(MBEDTLS_INCLUDE_DIRS \"${IDF_PATH}/components/mbedtls/mbedtls/include\" \"${IDF_PATH}/components/mbedtls/port/include\")
set(MBEDTLS_LIBRARIES mbedtls mbedcrypto mbedx509)
")

# Add the directory with our custom FindMbedTLS.cmake to CMAKE_MODULE_PATH
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_BINARY_DIR}")

# usrsctp is added with add_subdirectory, so it builds as a plain CMake target
# and does not inherit this component's REQUIRES include paths. sctp_userspace.c
# includes esp_pthread.h to put usrsctp's own thread stacks in SPIRAM, so that
# one path has to be handed over explicitly -- same approach as the mbedTLS
# shim above.
include_directories("${IDF_PATH}/components/pthread/include")

# Add compiler flags to suppress warnings
add_compile_options(
    -Wno-address-of-packed-member
    -Wno-unused-but-set-variable
    -Wno-unused-variable
    -Wno-unused-function
    -Wno-pointer-sign
    -Wno-implicit-function-declaration
    -Wno-incompatible-pointer-types
    -Wno-format
	-Wno-error=maybe-uninitialized
    -Wno-pedantic
    -Wno-error=pedantic
)

# usrsctp's own CMakeLists carries option(sctp_debug ... 1), so it defines
# SCTP_DEBUG for its 24 sources whatever this file does. Set before the
# subdirectory is added, because option() honors an already-set value. Without
# this, turning the instrumentation off silenced two of the three places the
# flag comes from and the build looked clean while remaining a debug build.
set(sctp_debug ${CONFIG_KVS_TRANSPORT_INSTRUMENTATION} CACHE BOOL "" FORCE)

# Add usrsctp as a subdirectory
add_subdirectory(${usrsctp_root_dir} ${CMAKE_CURRENT_BINARY_DIR}/usrsctp)

# Link against usrsctp library
target_link_libraries(${COMPONENT_LIB} PUBLIC usrsctp)

# usrsctp compiled for size, whatever the rest of the build uses: about 34 KB
# less flash, and measured on an ESP32-CAM, no less video throughput than at
# -O2. The later -O on the command line wins.
target_compile_options(usrsctp PRIVATE -Os)
