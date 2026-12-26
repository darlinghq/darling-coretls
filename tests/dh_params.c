/*
 * Copyright (C) 2026 Lubos Dolezel
 *
 * A client must end the handshake when the Diffie-Hellman group of a ServerKeyExchange
 * message cannot be one. It used to start the key generation with such a group, which did
 * not come to an end for some moduli.
 *
 * The server's messages are written by hand (RFC 5246, 7.4), for an anonymous cipher suite,
 * so that no certificate or signature is needed.
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <tls_handshake.h>
#include <tls_record.h>

#define DH_ANON_AES_128_CBC_SHA 0x0034 /* RFC 5246, A.5 */
#define ALERT_ILLEGAL_PARAMETER 47

static int failures;
static const char *current;

/* What the client sent since the last reset */
static struct {
	int alert;
	bool client_key_exchange;
} sent;

/* The 1024-bit MODP group of RFC 2409, 6.2 (second Oakley group); its generator is 2 */
static const uint8_t oakley2[128] = {
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc9, 0x0f, 0xda, 0xa2, 0x21, 0x68, 0xc2, 0x34,
	0xc4, 0xc6, 0x62, 0x8b, 0x80, 0xdc, 0x1c, 0xd1, 0x29, 0x02, 0x4e, 0x08, 0x8a, 0x67, 0xcc, 0x74,
	0x02, 0x0b, 0xbe, 0xa6, 0x3b, 0x13, 0x9b, 0x22, 0x51, 0x4a, 0x08, 0x79, 0x8e, 0x34, 0x04, 0xdd,
	0xef, 0x95, 0x19, 0xb3, 0xcd, 0x3a, 0x43, 0x1b, 0x30, 0x2b, 0x0a, 0x6d, 0xf2, 0x5f, 0x14, 0x37,
	0x4f, 0xe1, 0x35, 0x6d, 0x6d, 0x51, 0xc2, 0x45, 0xe4, 0x85, 0xb5, 0x76, 0x62, 0x5e, 0x7e, 0xc6,
	0xf4, 0x4c, 0x42, 0xe9, 0xa6, 0x37, 0xed, 0x6b, 0x0b, 0xff, 0x5c, 0xb6, 0xf4, 0x06, 0xb7, 0xed,
	0xee, 0x38, 0x6b, 0xfb, 0x5a, 0x89, 0x9f, 0xa5, 0xae, 0x9f, 0x24, 0x11, 0x7c, 0x4b, 0x1f, 0xe6,
	0x49, 0x28, 0x66, 0x51, 0xec, 0xe6, 0x53, 0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
};

static int on_write(tls_handshake_ctx_t ctx, const tls_buffer data, uint8_t type)
{
	if (type == tls_record_type_Alert && data.length == 2)
		sent.alert = data.data[1];
	if (type == tls_record_type_Handshake && data.length > 0 && data.data[0] == 16)
		sent.client_key_exchange = true;
	return 0;
}
static int on_message(tls_handshake_ctx_t ctx, tls_handshake_message_t message) { return 0; }
static void on_ready(tls_handshake_ctx_t ctx, bool write, bool ready) {}
static int on_timer(tls_handshake_ctx_t ctx, int attempt) { return 0; }
static int on_save(tls_handshake_ctx_t ctx, tls_buffer key, tls_buffer data) { return -1; }
static int on_load(tls_handshake_ctx_t ctx, tls_buffer key, tls_buffer *data) { return -1; }
static int on_delete(tls_handshake_ctx_t ctx, tls_buffer key) { return 0; }
static int on_delete_all(tls_handshake_ctx_t ctx) { return 0; }
static int on_pending(tls_handshake_ctx_t ctx, uint16_t suite, bool server, tls_buffer key) { return 0; }
static int on_advance(tls_handshake_ctx_t ctx) { return 0; }
static int on_version(tls_handshake_ctx_t ctx, tls_protocol_version version) { return 0; }
static int on_splitting(tls_handshake_ctx_t ctx, bool enable) { return 0; }

static tls_handshake_callbacks_t callbacks = {
	.write = on_write,
	.message = on_message,
	.ready = on_ready,
	.set_retransmit_timer = on_timer,
	.save_session_data = on_save,
	.load_session_data = on_load,
	.delete_session_data = on_delete,
	.delete_all_sessions = on_delete_all,
	.init_pending_cipher = on_pending,
	.advance_write_cipher = on_advance,
	.rollback_write_cipher = on_advance,
	.advance_read_cipher = on_advance,
	.set_protocol_version = on_version,
	.set_record_splitting = on_splitting,
};

static void on_alarm(int sig)
{
	(void)sig;
	/* only calls that are safe in a signal handler */
	write(1, "FAIL ", 5);
	write(1, current, strlen(current));
	write(1, ": the client did not come back\n", 31);
	_exit(1);
}

/* Passes one handshake message to the client. */
static int receive(tls_handshake_t client, uint8_t type, const uint8_t *body, size_t length)
{
	uint8_t *message = malloc(length + 4);
	message[0] = type;
	message[1] = length >> 16;
	message[2] = length >> 8;
	message[3] = length;
	memcpy(message + 4, body, length);
	int result = tls_handshake_process(client, (tls_buffer){ .data = message, .length = length + 4 },
		tls_record_type_Handshake);
	free(message);
	return result;
}

static size_t put(uint8_t *out, const uint8_t *value, size_t length)
{
	out[0] = length >> 8;
	out[1] = length;
	memcpy(out + 2, value, length);
	return length + 2;
}

static void check(const char *what, const uint8_t *prime, size_t prime_length,
	const uint8_t *generator, size_t generator_length, bool accepted)
{
	static const uint16_t suites[] = { DH_ANON_AES_128_CBC_SHA };
	static const uint8_t public_value[] = { 4 };
	uint8_t hello[38] = { 0x03, 0x03 };
	uint8_t exchange[1024];
	size_t length = 0;

	tls_handshake_t client = tls_handshake_create(false, false);
	tls_handshake_set_callbacks(client, &callbacks, NULL);
	tls_handshake_set_ciphersuites(client, suites, 1);
	memset(&sent, 0, sizeof(sent));
	current = what;
	alarm(20);

	hello[35] = DH_ANON_AES_128_CBC_SHA >> 8;
	hello[36] = DH_ANON_AES_128_CBC_SHA & 0xff;
	int result = tls_handshake_negotiate(client, NULL);
	if (result == 0)
		result = receive(client, 2, hello, sizeof(hello));
	if (result != 0) {
		printf("FAIL %s: result %d before the key exchange\n", what, result);
		failures++;
		goto out;
	}

	length += put(exchange + length, prime, prime_length);
	length += put(exchange + length, generator, generator_length);
	length += put(exchange + length, public_value, sizeof(public_value));
	result = receive(client, 12, exchange, length);
	if (accepted) {
		if (result == 0)
			result = receive(client, 14, NULL, 0);
		if (result != 0 || sent.alert != 0 || !sent.client_key_exchange) {
			printf("FAIL %s: result %d, alert %d, %s key exchange\n", what, result, sent.alert,
				sent.client_key_exchange ? "a" : "no");
			failures++;
			goto out;
		}
	} else {
		if (result == 0) {
			receive(client, 14, NULL, 0);
			printf("FAIL %s: accepted\n", what);
			failures++;
			goto out;
		}
		if (sent.alert != ALERT_ILLEGAL_PARAMETER) {
			printf("FAIL %s: alert %d\n", what, sent.alert);
			failures++;
			goto out;
		}
	}
	printf("PASS %s\n", what);
out:
	alarm(0);
	tls_handshake_destroy(client);
}

int main(void)
{
	static const uint8_t two[] = { 2 }, one[] = { 1 }, zero[] = { 0 };
	uint8_t number[137];

	setbuf(stdout, NULL);
	signal(SIGALRM, on_alarm);

	check("a 1024-bit group", oakley2, sizeof(oakley2), two, 1, true);
	memset(number, 0, sizeof(number));
	memcpy(number + 9, oakley2, sizeof(oakley2));
	check("the same prime with zero bytes in front", number, sizeof(number), two, 1, true);

	check("no prime", zero, 0, two, 1, false);
	memset(number, 0, sizeof(number));
	check("prime 0", number, 128, two, 1, false);
	number[127] = 1;
	check("prime 1", number, 128, two, 1, false);
	memcpy(number, oakley2, sizeof(oakley2));
	number[127] = 0xfe;
	check("an even prime", number, 128, two, 1, false);
	memset(number, 0, sizeof(number));
	number[0] = 1;
	check("prime 2^64", number, 9, two, 1, false);
	check("prime 2^1024", number, 129, two, 1, false);
	number[0] = 0;
	number[8] = 1;
	check("prime 2^1024 with zero bytes in front", number, 137, two, 1, false);

	check("generator 0", oakley2, sizeof(oakley2), zero, 1, false);
	check("generator 1", oakley2, sizeof(oakley2), one, 1, false);
	memcpy(number, oakley2, sizeof(oakley2));
	number[127]--;
	check("generator p - 1", oakley2, sizeof(oakley2), number, 128, false);
	check("generator p", oakley2, sizeof(oakley2), oakley2, 128, false);
	memset(number, 0xff, sizeof(number));
	check("a generator longer than the prime", oakley2, sizeof(oakley2), number, 137, false);

	printf("%d failure(s)\n", failures);
	return failures != 0;
}
