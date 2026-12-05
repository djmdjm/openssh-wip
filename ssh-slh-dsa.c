/* $OpenBSD$ */
/*
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/* draft-josefsson-ssh-sphincs-02 */

#include <sys/types.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#include "crypto_api.h"
#include "sshbuf.h"
#include "ssherr.h"
#define SSHKEY_INTERNAL
#include "sshkey.h"
#include "log.h"

#define SSH_SLH_DSA_SHA2_128F_ALG_NAME "ssh-slh-dsa-sha2-128f"

static void
ssh_slh_dsa_sha2_128f_cleanup(struct sshkey *k)
{
	freezero(k->slh_dsa_pk, SLH_DSA_SHA2_128F_PUBLICKEYBYTES);
	freezero(k->slh_dsa_sk, SLH_DSA_SHA2_128F_KEYPAIRSEEDBYTES);
	k->slh_dsa_pk = NULL;
	k->slh_dsa_sk = NULL;
}

static int
ssh_slh_dsa_sha2_128f_equal(const struct sshkey *a, const struct sshkey *b)
{
	if (a->slh_dsa_pk == NULL || b->slh_dsa_pk == NULL)
		return 0;
	if (memcmp(a->slh_dsa_pk, b->slh_dsa_pk,
	    SLH_DSA_SHA2_128F_PUBLICKEYBYTES) != 0)
		return 0;
	return 1;
}

static int
ssh_slh_dsa_sha2_128f_serialize_public(const struct sshkey *key,
    struct sshbuf *b, enum sshkey_serialize_rep opts)
{
	int r;

	if (key->slh_dsa_pk == NULL)
		return SSH_ERR_INVALID_ARGUMENT;
	if ((r = sshbuf_put_string(b, key->slh_dsa_pk,
	    SLH_DSA_SHA2_128F_PUBLICKEYBYTES)) != 0)
		return r;

	return 0;
}

static int
ssh_slh_dsa_sha2_128f_serialize_private(const struct sshkey *key,
    struct sshbuf *b, enum sshkey_serialize_rep opts)
{
	int r;

	if (key->slh_dsa_sk == NULL)
		return SSH_ERR_INVALID_ARGUMENT;
	if (!sshkey_is_cert(key)) {
		if ((r = ssh_slh_dsa_sha2_128f_serialize_public(key,
		    b, opts)) != 0)
			return r;
	}
	if ((r = sshbuf_put_string(b, key->slh_dsa_sk,
	    SLH_DSA_SHA2_128F_KEYPAIRSEEDBYTES)) != 0)
		return r;

	return 0;
}

static int
ssh_slh_dsa_sha2_128f_deserialize_public(const char *ktype, struct sshbuf *b,
    struct sshkey *key)
{
	u_char *pk = NULL;
	size_t len = 0;
	int r;

	if ((r = sshbuf_get_string(b, &pk, &len)) != 0)
		return r;
	if (len != SLH_DSA_SHA2_128F_PUBLICKEYBYTES) {
		freezero(pk, len);
		return SSH_ERR_INVALID_FORMAT;
	}
	key->slh_dsa_pk = pk;
	return 0;
}

static int
ssh_slh_dsa_sha2_128f_deserialize_private(const char *ktype, struct sshbuf *b,
    struct sshkey *key)
{
	int r;
	size_t sklen = 0;
	u_char *sk = NULL;

	if (!sshkey_is_cert(key)) {
		if ((r = ssh_slh_dsa_sha2_128f_deserialize_public(ktype,
		    b, key)) != 0)
			return r;
	}
	if ((r = sshbuf_get_string(b, &sk, &sklen)) != 0)
		goto out;
	if (sklen != SLH_DSA_SHA2_128F_KEYPAIRSEEDBYTES) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	key->slh_dsa_sk = sk;
	sk = NULL; /* transferred */
	r = 0;
 out:
	freezero(sk, sklen);
	return r;
}

static int
ssh_slh_dsa_sha2_128f_generate(struct sshkey *k, int bits)
{
	u_char full_sk[SLH_DSA_SHA2_128F_SECRETKEYBYTES];
	int r = SSH_ERR_INTERNAL_ERROR;

	ssh_slh_dsa_sha2_128f_cleanup(k);
	if ((k->slh_dsa_pk = malloc(SLH_DSA_SHA2_128F_PUBLICKEYBYTES)) == NULL ||
	    (k->slh_dsa_sk = malloc(SLH_DSA_SHA2_128F_KEYPAIRSEEDBYTES)) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	arc4random_buf(k->slh_dsa_sk, SLH_DSA_SHA2_128F_KEYPAIRSEEDBYTES);
	if (crypto_sign_slh_dsa_sha2_128f_keypair_seeded(k->slh_dsa_pk,
	    full_sk, k->slh_dsa_sk) != 0) {
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}
	r = 0;
 out:
	explicit_bzero(full_sk, sizeof(full_sk));
	if (r != 0)
		ssh_slh_dsa_sha2_128f_cleanup(k);
	return r;
}

static int
ssh_slh_dsa_sha2_128f_copy_public(const struct sshkey *from, struct sshkey *to)
{
	if (from->slh_dsa_pk == NULL)
		return SSH_ERR_INVALID_ARGUMENT;
	if ((to->slh_dsa_pk = malloc(SLH_DSA_SHA2_128F_PUBLICKEYBYTES)) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	memcpy(to->slh_dsa_pk, from->slh_dsa_pk,
	    SLH_DSA_SHA2_128F_PUBLICKEYBYTES);
	return 0;
}

static int
ssh_slh_dsa_sha2_128f_sign(struct sshkey *key,
    u_char **sigp, size_t *lenp, const u_char *data, size_t datalen,
    const char *alg, const char *sk_provider, const char *sk_pin,
    u_int compat)
{
	u_char full_sk[SLH_DSA_SHA2_128F_SECRETKEYBYTES];
	u_char pk_tmp[SLH_DSA_SHA2_128F_PUBLICKEYBYTES];
	u_char sig[SLH_DSA_SHA2_128F_SIGBYTES];
	struct sshbuf *b = NULL;
	int r = SSH_ERR_INTERNAL_ERROR;

	if (lenp != NULL)
		*lenp = 0;
	if (sigp != NULL)
		*sigp = NULL;

	if (key == NULL ||
	    sshkey_type_plain(key->type) != KEY_SLH_DSA_SHA2_128F ||
	    key->slh_dsa_sk == NULL)
		return SSH_ERR_INVALID_ARGUMENT;

	if (crypto_sign_slh_dsa_sha2_128f_keypair_seeded(pk_tmp, full_sk,
	    key->slh_dsa_sk) != 0 ||
	    crypto_sign_slh_dsa_sha2_128f(sig, data, datalen, full_sk) != 0) {
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}

	if ((b = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if ((r = sshbuf_put_cstring(b, SSH_SLH_DSA_SHA2_128F_ALG_NAME)) != 0 ||
	    (r = sshbuf_put_string(b, sig, sizeof(sig))) != 0)
		goto out;

	if (sigp != NULL) {
		if ((*sigp = malloc(sshbuf_len(b))) == NULL) {
			r = SSH_ERR_ALLOC_FAIL;
			goto out;
		}
		memcpy(*sigp, sshbuf_ptr(b), sshbuf_len(b));
	}
	if (lenp != NULL)
		*lenp = sshbuf_len(b);
	r = 0;
 out:
	sshbuf_free(b);
	explicit_bzero(full_sk, sizeof(full_sk));
	explicit_bzero(pk_tmp, sizeof(pk_tmp));
	explicit_bzero(sig, sizeof(sig));
	return r;
}

static int
ssh_slh_dsa_sha2_128f_verify(const struct sshkey *key,
    const u_char *sig, size_t siglen, const u_char *data, size_t dlen,
    const char *alg, u_int compat, struct sshkey_sig_details **detailsp)
{
	struct sshbuf *b = NULL;
	char *ktype = NULL;
	const u_char *sigblob;
	size_t len;
	int r;

	if (key == NULL ||
	    sshkey_type_plain(key->type) != KEY_SLH_DSA_SHA2_128F ||
	    key->slh_dsa_pk == NULL ||
	    sig == NULL || siglen == 0)
		return SSH_ERR_INVALID_ARGUMENT;

	if ((b = sshbuf_from(sig, siglen)) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	if ((r = sshbuf_get_cstring(b, &ktype, NULL)) != 0 ||
	    (r = sshbuf_get_string_direct(b, &sigblob, &len)) != 0)
		goto out;
	if (strcmp(SSH_SLH_DSA_SHA2_128F_ALG_NAME, ktype) != 0) {
		r = SSH_ERR_KEY_TYPE_MISMATCH;
		goto out;
	}
	if (sshbuf_len(b) != 0) {
		r = SSH_ERR_UNEXPECTED_TRAILING_DATA;
		goto out;
	}
	if (len != SLH_DSA_SHA2_128F_SIGBYTES) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}

	if (crypto_sign_slh_dsa_sha2_128f_verify(sigblob, data, dlen,
	    key->slh_dsa_pk) != 0) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}

	r = 0;
 out:
	sshbuf_free(b);
	free(ktype);
	return r;
}

static const struct sshkey_impl_funcs sshkey_slh_dsa_sha2_128f_funcs = {
	/* .size = */		NULL,
	/* .alloc = */		NULL,
	/* .cleanup = */	ssh_slh_dsa_sha2_128f_cleanup,
	/* .equal = */		ssh_slh_dsa_sha2_128f_equal,
	/* .ssh_serialize_public = */ ssh_slh_dsa_sha2_128f_serialize_public,
	/* .ssh_deserialize_public = */ ssh_slh_dsa_sha2_128f_deserialize_public,
	/* .ssh_serialize_private = */ ssh_slh_dsa_sha2_128f_serialize_private,
	/* .ssh_deserialize_private = */ ssh_slh_dsa_sha2_128f_deserialize_private,
	/* .generate = */	ssh_slh_dsa_sha2_128f_generate,
	/* .copy_public = */	ssh_slh_dsa_sha2_128f_copy_public,
	/* .sign = */		ssh_slh_dsa_sha2_128f_sign,
	/* .verify = */		ssh_slh_dsa_sha2_128f_verify,
};

const struct sshkey_impl sshkey_slh_dsa_sha2_128f_impl = {
	/* .name = */		"ssh-slh-dsa-sha2-128f",
	/* .shortname = */	"SLH-DSA-SHA2-128F",
	/* .sigalg = */		NULL,
	/* .type = */		KEY_SLH_DSA_SHA2_128F,
	/* .nid = */		0,
	/* .cert = */		0,
	/* .sigonly = */	0,
	/* .keybits = */	256,
	/* .funcs = */		&sshkey_slh_dsa_sha2_128f_funcs,
};

const struct sshkey_impl sshkey_slh_dsa_sha2_128f_cert_impl = {
	/* .name = */		"ssh-slh-dsa-sha2-128f-cert",
	/* .shortname = */	"SLH-DSA-SHA2-128F-CERT",
	/* .sigalg = */		NULL,
	/* .type = */		KEY_SLH_DSA_SHA2_128F_CERT,
	/* .nid = */		0,
	/* .cert = */		1,
	/* .sigonly = */	0,
	/* .keybits = */	256,
	/* .funcs = */		&sshkey_slh_dsa_sha2_128f_funcs,
};
