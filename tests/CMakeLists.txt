# The test programs are Mach-O, so ctest runs them inside Darling.
set(DARLING_TEST_RUNNER "darling;exec" CACHE STRING "Command that runs a Darling test binary")

# RSA public keys that corecrypto refuses.
add_darling_executable(test_coretls_rsa_public_key rsa_public_key.c)
install(TARGETS test_coretls_rsa_public_key DESTINATION libexec/darling/usr/libexec)
add_test(NAME coretls_rsa_public_key COMMAND ${DARLING_TEST_RUNNER} $<TARGET_FILE:test_coretls_rsa_public_key>)
