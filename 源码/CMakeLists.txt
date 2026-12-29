cmake_minimum_required(VERSION 3.20)
project(fido-demo LANGUAGES C)
set(CMAKE_C_STANDARD 11)
find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)
find_package(Threads REQUIRED)

set(V ${CMAKE_CURRENT_SOURCE_DIR}/build/vendor)
set(S ${V}/libsodium-stable/src/libsodium)
file(GLOB archives src/vendor/*.tar.gz)
add_custom_command(OUTPUT ${V}/.ready
  BYPRODUCTS ${V}/libmlkem.a ${V}/oqs/lib/liboqs.a ${S}/.libs/libsodium.a
  COMMAND ${CMAKE_COMMAND} -E env CC=${CMAKE_C_COMPILER} sh src/vendor/build.sh
  WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
  DEPENDS src/vendor/build.sh src/vendor/SHA256SUMS ${archives} VERBATIM)
add_custom_target(vendor DEPENDS ${V}/.ready)
file(GLOB TEMPO_SOURCES CONFIGURE_DEPENDS src/vendor/tempo/*.c)
add_executable(fido-demo app/main.c
  src/provision.c src/ctap.c src/pake/tempo.c src/webauthn.c ${TEMPO_SOURCES})
target_compile_options(fido-demo PRIVATE -fno-strict-aliasing)
add_dependencies(fido-demo vendor)
target_compile_definitions(fido-demo PRIVATE _POSIX_C_SOURCE=200809L)
target_include_directories(fido-demo PRIVATE include src/internal ${S}/include ${V}/oqs/include
  ${V}/liboqs/src/common/pqclean_shims)
target_link_libraries(fido-demo PRIVATE ${V}/libmlkem.a ${V}/oqs/lib/liboqs.a
  ${S}/.libs/libsodium.a OpenSSL::Crypto Threads::Threads m)
enable_testing()
add_test(NAME relogin COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/examples/relogin.sh" $<TARGET_FILE:fido-demo>)
