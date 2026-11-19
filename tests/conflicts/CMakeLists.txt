add_executable(file_conflict_tests file_conflict_tests.cpp)
target_include_directories(file_conflict_tests PRIVATE "${CMAKE_SOURCE_DIR}/src")
if(MSVC)
  target_compile_options(file_conflict_tests PRIVATE /utf-8 /EHsc)
endif()
add_test(NAME file_conflict_renaming COMMAND file_conflict_tests
  "${CMAKE_BINARY_DIR}/conflict-test-fixtures")

if(MSVC)
  # Always exercise the Debug CRT, including when the app's Release build is tested.
  add_executable(debug_heap_audit_tests debug_heap_audit_tests.cpp)
  target_include_directories(debug_heap_audit_tests PRIVATE "${CMAKE_SOURCE_DIR}/src")
  target_compile_definitions(debug_heap_audit_tests PRIVATE _DEBUG)
  set_target_properties(debug_heap_audit_tests PROPERTIES MSVC_RUNTIME_LIBRARY MultiThreadedDebugDLL)
  target_compile_options(debug_heap_audit_tests PRIVATE /EHsc)
  file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/heap-audit-fixtures")
  add_test(NAME debug_heap_audit COMMAND debug_heap_audit_tests "${CMAKE_BINARY_DIR}/heap-audit-fixtures")

  add_executable(debug_heap_shutdown_tests debug_heap_shutdown_tests.cpp
    "${CMAKE_SOURCE_DIR}/src/common/heap.cpp"
    "${CMAKE_SOURCE_DIR}/src/common/lstrfix.cpp")
  target_include_directories(debug_heap_shutdown_tests PRIVATE ${SAL_COMMON_INCLUDES})
  target_compile_definitions(debug_heap_shutdown_tests PRIVATE _DEBUG INSIDE_SALAMANDER)
  target_compile_options(debug_heap_shutdown_tests PRIVATE /EHsc /utf-8)
  set_target_properties(debug_heap_shutdown_tests PROPERTIES MSVC_RUNTIME_LIBRARY MultiThreadedDebugDLL)
  foreach(mode clean freed live balanced)
    add_test(NAME debug_heap_shutdown_${mode} COMMAND debug_heap_shutdown_tests
      ${mode} "${CMAKE_BINARY_DIR}/heap-audit-fixtures")
  endforeach()
endif()
