# File Encryption uses Sally's wide-string plugin SDK and standalone workers.
sal_add_plugin(NAME encrypt
  SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/encrypt.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/crypto.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/tree.cpp"
  RC "${CMAKE_CURRENT_SOURCE_DIR}/encrypt.rc"
  DEF "${CMAKE_CURRENT_SOURCE_DIR}/encrypt.def"
  LIBS bcrypt advapi32
  NO_SHARED NO_PCH NO_LANG
)

if(SAL_PLATFORM STREQUAL "x64")
  set(_crypto_name "libcrypto-3-x64.dll")
elseif(SAL_PLATFORM STREQUAL "ARM64")
  set(_crypto_name "libcrypto-3-arm64.dll")
else()
  set(_crypto_name "libcrypto-3.dll")
endif()
target_compile_definitions(plugin_encrypt PRIVATE "SALCRYPT_CRYPTO_DLL=L\"${_crypto_name}\"")
if(MSVC)
  target_compile_options(plugin_encrypt PRIVATE /utf-8 /EHsc /UTRACE_ENABLE)
endif()

set(SALLY_ENCRYPT_ENGINE_DIR "${CMAKE_BINARY_DIR}/encrypt-runtime/engine" CACHE PATH
  "Matching-architecture 7-Zip runtime directory (7z.exe, 7z.dll, License.txt)")
set(SALLY_ENCRYPT_CRYPTO_DIR "${CMAKE_BINARY_DIR}/encrypt-runtime/openssl" CACHE PATH
  "Matching-architecture OpenSSL 3 runtime directory (libcrypto and OpenSSL-LICENSE.txt)")
if(EXISTS "${SALLY_ENCRYPT_ENGINE_DIR}/7z.exe" AND EXISTS "${SALLY_ENCRYPT_ENGINE_DIR}/7z.dll"
    AND EXISTS "${SALLY_ENCRYPT_ENGINE_DIR}/License.txt")
  install(FILES "${SALLY_ENCRYPT_ENGINE_DIR}/7z.exe" "${SALLY_ENCRYPT_ENGINE_DIR}/7z.dll"
    "${SALLY_ENCRYPT_ENGINE_DIR}/License.txt" DESTINATION plugins/encrypt/engine)
else()
  message(WARNING "Encrypt: archive methods need a 7-Zip runtime; set SALLY_ENCRYPT_ENGINE_DIR")
endif()
if(EXISTS "${SALLY_ENCRYPT_CRYPTO_DIR}/${_crypto_name}"
    AND EXISTS "${SALLY_ENCRYPT_CRYPTO_DIR}/OpenSSL-LICENSE.txt")
  install(FILES "${SALLY_ENCRYPT_CRYPTO_DIR}/${_crypto_name}"
    "${SALLY_ENCRYPT_CRYPTO_DIR}/OpenSSL-LICENSE.txt" DESTINATION utils)
else()
  message(WARNING "Encrypt: .salenc methods need OpenSSL 3; set SALLY_ENCRYPT_CRYPTO_DIR")
endif()
