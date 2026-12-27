# CMake toolchain file for the mipsel-unknown-linux-musl (OpenWrt
# ramips/mt7621, mipsel_24kc, soft-float) release job.
#
# boring-sys reads CMAKE_TOOLCHAIN_FILE_<target> (which the cmake crate
# forwards as -DCMAKE_TOOLCHAIN_FILE) and, when it is set, leaves the
# compiler and CMake options to this file.
#
# BUILD_TESTING is forced off so BoringSSL skips googletest and
# third_party/benchmark. benchmark's std::regex feature probes use
# try_compile and fail to link with the OpenWrt wrapper toolchain, which
# aborts BoringSSL's configure even though no tests are built.

set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR mips)

set(OPENWRT_TOOLCHAIN "/opt/openwrt-toolchain/toolchain-mipsel_24kc_gcc-14.3.0_musl" CACHE PATH "OpenWrt mipsel_24kc musl toolchain")

set(CMAKE_C_COMPILER "${OPENWRT_TOOLCHAIN}/bin/mipsel-openwrt-linux-musl-gcc")
set(CMAKE_CXX_COMPILER "${OPENWRT_TOOLCHAIN}/bin/mipsel-openwrt-linux-musl-g++")
set(CMAKE_AR "${OPENWRT_TOOLCHAIN}/bin/mipsel-openwrt-linux-musl-ar" CACHE FILEPATH "Archiver")
set(CMAKE_RANLIB "${OPENWRT_TOOLCHAIN}/bin/mipsel-openwrt-linux-musl-ranlib" CACHE FILEPATH "Ranlib")

set(CMAKE_C_FLAGS_INIT "-march=24kc -msoft-float")
set(CMAKE_CXX_FLAGS_INIT "-march=24kc -msoft-float")
set(CMAKE_EXE_LINKER_FLAGS_INIT "-msoft-float")

set(CMAKE_FIND_ROOT_PATH "${OPENWRT_TOOLCHAIN}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

set(BUILD_TESTING OFF CACHE BOOL "BoringSSL tests and benchmarks are not built for OpenWrt" FORCE)
