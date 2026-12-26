# The test programs are Mach-O, so ctest runs them inside Darling.
set(DARLING_TEST_RUNNER "darling;exec" CACHE STRING "Command that runs a Darling test binary")

# RSA public keys that corecrypto refuses.
add_darling_executable(test_coretls_rsa_public_key rsa_public_key.c)
install(TARGETS test_coretls_rsa_public_key DESTINATION libexec/darling/usr/libexec)
add_test(NAME coretls_rsa_public_key COMMAND ${DARLING_TEST_RUNNER} $<TARGET_FILE:test_coretls_rsa_public_key>)

# Diffie-Hellman groups in a ServerKeyExchange message. The limit is for the group that never
# let the client finish its key.
add_darling_executable(test_coretls_dh_params dh_params.c)
install(TARGETS test_coretls_dh_params DESTINATION libexec/darling/usr/libexec)
add_test(NAME coretls_dh_params COMMAND ${DARLING_TEST_RUNNER} $<TARGET_FILE:test_coretls_dh_params>)
set_tests_properties(coretls_dh_params PROPERTIES TIMEOUT 60)
