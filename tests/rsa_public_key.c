/*
 * Copyright (C) 2026 Lubos Dolezel
 *
 * tls_handshake_set_peer_rsa_public_key and tls_handshake_set_encrypt_rsa_public_key
 * must report a key that corecrypto refuses. When they ignored that error, the
 * handshake went on with a key context that had not been filled in.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tls_handshake.h>

static int failures;

static void check(tls_handshake_t handshake, const char *what, uint8_t *modulus, size_t length, bool accepted)
{
	static uint8_t e[] = {0x01, 0x00, 0x01};
	const tls_buffer mod = {.length = length, .data = modulus};
	const tls_buffer exp = {.length = sizeof(e), .data = e};
	const int peer = tls_handshake_set_peer_rsa_public_key(handshake, &mod, &exp);
	const int encrypt = tls_handshake_set_encrypt_rsa_public_key(handshake, &mod, &exp);

	if ((peer == 0) != accepted || (encrypt == 0) != accepted) {
		printf("FAIL %s: results %d and %d\n", what, peer, encrypt);
		failures++;
	} else {
		printf("PASS %s\n", what);
	}
}

int main(void)
{
	tls_handshake_t handshake = tls_handshake_create(false, false);
	uint8_t *modulus = malloc(2056);

	if (handshake == NULL || modulus == NULL) {
		printf("FAIL setup\n");
		return 1;
	}

	memset(modulus, 0xff, 2056);
	check(handshake, "2048 bits", modulus, 256, true);
	check(handshake, "16384 bits", modulus, 2048, true);
	check(handshake, "16448 bits", modulus, 2056, false);

	/* 2^2048 has no reciprocal of the size that the modular reduction needs */
	memset(modulus, 0, 264);
	modulus[7] = 1;
	check(handshake, "2^2048", modulus, 264, false);

	/* a refused key leaves nothing behind that a later one or the cleanup trips over */
	memset(modulus, 0xff, 256);
	check(handshake, "2048 bits after refused keys", modulus, 256, true);
	tls_handshake_destroy(handshake);
	free(modulus);

	printf("%d failure(s)\n", failures);
	return failures != 0;
}
