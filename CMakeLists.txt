cmake_minimum_required(VERSION 3.16)
project(bibifi_fileserver VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(BIBIFI_BUILD_TESTS "Build tests" ON)
option(BIBIFI_ENABLE_PENDING_CONTRACTS "Enable pending spec contract tests" OFF)

find_package(OpenSSL REQUIRED)

add_library(bibifi_core
    src/app/fileserver_app.cpp
    src/auth/keyfile_reader.cpp
    src/auth/auth_manager.cpp
    src/cli/command_parser.cpp
    src/cli/shell.cpp
    src/commands/command_handlers.cpp
    src/core/validation.cpp
    src/crypto/crypto_provider.cpp
    src/crypto/encoding_utils.cpp
    src/crypto/openssl_utils.cpp
    src/io/file_utils.cpp
    src/share/share_index.cpp
    src/users/user_manager.cpp
    src/users/registry_store.cpp
    src/vfs/path_resolver.cpp
    src/vfs/permission_engine.cpp
    src/vfs/vfs_service.cpp
)

target_include_directories(bibifi_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_compile_options(bibifi_core PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(bibifi_core PUBLIC OpenSSL::Crypto)

add_executable(fileserver src/main.cpp)
target_link_libraries(fileserver PRIVATE bibifi_core)
target_compile_options(fileserver PRIVATE -Wall -Wextra -Wpedantic)

#if(BIBIFI_BUILD_TESTS)
#    enable_testing()
#
#    add_library(test_support
#        tests/support/binary_locator.cpp
#        tests/support/case_runner.cpp
#        tests/support/fixture_loader.cpp
#        tests/support/process_runner.cpp
#        tests/support/temp_workspace.cpp
#        tests/support/transcript_matcher.cpp
#    )
#    target_include_directories(test_support PUBLIC tests/support include src)
#    target_compile_options(test_support PRIVATE -Wall -Wextra -Wpedantic)
#    target_compile_definitions(test_support PUBLIC TESTS_ROOT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests")
#
#    add_executable(unit_tests
#        tests/unit/test_main.cpp
#        tests/unit/test_auth_manager.cpp
#        tests/unit/test_crypto_provider.cpp
#        tests/unit/test_parser.cpp
#        tests/unit/test_path_resolver.cpp
#        tests/unit/test_permission_engine.cpp
#        tests/unit/test_coverage_unit.cpp
#    )
#    target_link_libraries(unit_tests PRIVATE bibifi_core test_support)
#    add_test(NAME unit_tests COMMAND unit_tests)
#    set_tests_properties(unit_tests PROPERTIES LABELS "unit")
#
#    add_executable(integration_cli_tests
#        tests/integration/test_main.cpp
#        tests/integration/test_bootstrap_and_login.cpp
#        tests/integration/test_command_contracts.cpp
#        tests/integration/test_deep_paths_contracts.cpp
#        tests/integration/test_edge_case_contracts.cpp
#        tests/integration/test_navigation_contracts.cpp
#        tests/integration/test_file_ops_contracts.cpp
#        tests/integration/test_large_file_contracts.cpp
#        tests/integration/test_large_listing_contracts.cpp
#        tests/integration/test_path_normalization_contracts.cpp
#        tests/integration/test_share_contracts.cpp
#        tests/integration/test_admin_contracts.cpp
#        tests/integration/test_gap_coverage.cpp
#        tests/integration/test_coverage_boost.cpp
#    )
#    target_link_libraries(integration_cli_tests PRIVATE bibifi_core test_support)
#    target_compile_definitions(integration_cli_tests PRIVATE FILESERVER_PATH="$<TARGET_FILE:fileserver>")
#
#    add_test(NAME integration_contract_tests COMMAND integration_cli_tests)
#    set_tests_properties(integration_contract_tests PROPERTIES LABELS "contract")
#
#    add_test(NAME integration_pending_tests COMMAND integration_cli_tests --mode=pending)
#    set_tests_properties(integration_pending_tests PROPERTIES LABELS "contract;pending")
#    if(NOT BIBIFI_ENABLE_PENDING_CONTRACTS)
#        set_tests_properties(integration_pending_tests PROPERTIES DISABLED TRUE)
#    endif()

#    add_executable(security_tests
#        tests/security/test_main.cpp
#        tests/security/test_aead_tamper.cpp
#        tests/security/test_blob_ciphertext_tamper.cpp
#        tests/security/test_blob_truncation.cpp
#        tests/security/test_blob_signature_tamper.cpp
#        tests/security/test_cli_fuzz.cpp
#        tests/security/test_concurrent_share_ls.cpp
#        tests/security/test_forbidden_paths.cpp
#        tests/security/test_keyfile_malformed.cpp
#        tests/security/test_encryption_at_rest.cpp
#        tests/security/test_nonce_freshness.cpp
#        tests/security/test_no_plaintext_metadata.cpp
#        tests/security/test_owner_pub_swap_share.cpp
#        tests/security/test_root_pub_swap.cpp
#        tests/security/test_mkfile_key_substitution.cpp
#        tests/security/test_share_alias_collision.cpp
#        tests/security/test_share_capsule_ciphertext_tamper.cpp
#        tests/security/test_share_capsule_tamper.cpp
#        tests/security/test_share_index_full.cpp
#        tests/security/test_share_index_rescan.cpp
#        tests/security/test_shared_concurrent_reads.cpp
#        tests/security/test_symlink_escape.cpp
#        tests/security/test_shares_db_tamper.cpp
#        tests/security/test_adversarial_parsers.cpp
#        tests/security/test_share_overflow.cpp
#        tests/security/test_coverage_tamper.cpp
#    )
#    target_link_libraries(security_tests PRIVATE bibifi_core test_support)
#    target_compile_definitions(security_tests PRIVATE FILESERVER_PATH="$<TARGET_FILE:fileserver>")
#
#    add_test(NAME security_core_tests COMMAND security_tests)
#    set_tests_properties(security_core_tests PROPERTIES LABELS "security")
#
#    add_test(NAME security_pending_tests COMMAND security_tests --mode=pending)
#    set_tests_properties(security_pending_tests PROPERTIES LABELS "security;pending")
#    if(NOT BIBIFI_ENABLE_PENDING_CONTRACTS)
#        set_tests_properties(security_pending_tests PROPERTIES DISABLED TRUE)
#    endif()
#
#    add_executable(regression_tests
#        tests/regression/test_main.cpp
#        tests/regression/test_regressions.cpp
#    )
#    target_link_libraries(regression_tests PRIVATE bibifi_core test_support)
#    add_test(NAME regression_tests COMMAND regression_tests)
#    set_tests_properties(regression_tests PROPERTIES LABELS "regression")
#endif()
