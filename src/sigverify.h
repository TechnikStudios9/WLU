#ifndef WLU_SIGVERIFY_H
#define WLU_SIGVERIFY_H
#include <stddef.h>
/* Ed25519: msg signed by the key compiled in (keys/wlu-pub.hex). sig_text = 128 hex chars (whitespace allowed after). 1 = valid. */
int wlu_verify_signature(const unsigned char *msg, size_t len, const char *sig_text, size_t sig_len);
int wlu_verify_with_key(const unsigned char *msg, size_t len, const char *sig_text, size_t sig_len, const unsigned char pub[32]);
#endif
