include(FetchContent)
if(POLICY CMP0135)
  cmake_policy(SET CMP0135 NEW)
endif()
FetchContent_Declare(sally_libssh2
  URL https://libssh2.org/download/libssh2-1.11.1.tar.gz
  URL_HASH SHA256=d9ec76cbe34db98eec3539fe2c899d26b0c837cb3eb466a56b0f109cabf658f7
  SOURCE_SUBDIR sally-configures-this-dependency)
FetchContent_MakeAvailable(sally_libssh2)
function(sally_add_libssh2)
  set(CMAKE_POLICY_DEFAULT_CMP0077 NEW)
  set(CMAKE_POLICY_DEFAULT_CMP0126 NEW)
  set(BUILD_SHARED_LIBS OFF)
  set(BUILD_STATIC_LIBS ON)
  set(BUILD_EXAMPLES OFF)
  set(BUILD_TESTING OFF)
  set(CRYPTO_BACKEND WinCNG)
  set(ENABLE_ECDSA_WINCNG ON)
  add_subdirectory("${sally_libssh2_SOURCE_DIR}" "${sally_libssh2_BINARY_DIR}" EXCLUDE_FROM_ALL)
endfunction()
sally_add_libssh2()

sal_add_plugin(NAME sftp
  SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/plugin.cpp" "${CMAKE_CURRENT_SOURCE_DIR}/session.cpp"
  RC "${CMAKE_CURRENT_SOURCE_DIR}/sftp.rc"
  DEF "${CMAKE_CURRENT_SOURCE_DIR}/sftp.def"
  DEFINES LIBSSH2_API=
  LIBS libssh2::libssh2 ws2_32 advapi32 ole32
  NO_SHARED NO_PCH NO_LANG)
if(MSVC)
  target_compile_options(plugin_sftp PRIVATE /utf-8 /EHsc /UTRACE_ENABLE)
endif()
install(FILES "${sally_libssh2_SOURCE_DIR}/COPYING" DESTINATION plugins/sftp
  RENAME libssh2-LICENSE.txt)

add_executable(sftp_session_tests EXCLUDE_FROM_ALL
  "${CMAKE_SOURCE_DIR}/tests/sftp/session_tests.cpp" session.cpp)
target_include_directories(sftp_session_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_SOURCE_DIR}/src")
target_link_libraries(sftp_session_tests PRIVATE libssh2::libssh2 ws2_32 ole32)
if(MSVC)
  target_compile_options(sftp_session_tests PRIVATE /utf-8 /EHsc)
endif()
