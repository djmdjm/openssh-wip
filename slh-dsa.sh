#!/bin/sh
# Placed in the Public Domain.

WANT_REVISION="main"

SCRIPT_DIR="$PWD"
SLHDSA_DIR="${SLHDSA_DIR:-$SCRIPT_DIR/slhdsa-c}"

die() { echo "slh-dsa.sh: $*" >&2; exit 1; }

set -xeuo pipefail
test -d $SLHDSA_DIR || git clone https://github.com/pq-code-package/slhdsa-c
cd $SLHDSA_DIR
test `git diff | wc -l` -ne 0 && die "tree has unstaged changes"
git fetch
git checkout -B main 1>&2
git reset --hard $WANT_REVISION 1>&2
cd $SCRIPT_DIR
SLHDSA_REVISION=$(git -C "$SLHDSA_DIR" rev-parse HEAD)
set +x

OUT="$SCRIPT_DIR/slh-dsa.c"
NEW="$OUT.new"
CHECK_C="$SCRIPT_DIR/slh-dsa_check.c"
CHECK="$SCRIPT_DIR/slh-dsa_check"
OBJ="$SCRIPT_DIR/slh-dsa_obj.o"

cleanup() { rm -f "$NEW" "$CHECK_C" "$CHECK" "$OBJ"; }
trap cleanup EXIT HUP INT TERM

test -d "$SLHDSA_DIR/.git" || die "$SLHDSA_DIR is not an slhdsa-c checkout"
test -z "$(git -C "$SLHDSA_DIR" status --short)" || \
    die "slhdsa-c tree has uncommitted changes"

for f in LICENSE slh_sys.h plat_local.h slh_param.h sha2_api.h \
    slh_var.h slh_adrs.h sha2_256.c slh_sha2.c slh_dsa.c; do
	test -f "$SLHDSA_DIR/$f" || die "missing slhdsa-c source: $f"
done

(
	printf '/*  $Open'; printf 'BSD$ */\n\n'
	echo "/* Extracted from slhdsa-c revision $SLHDSA_REVISION (SLH-DSA-SHA2-128f only) */"
	echo
	echo "/*"
	sed -n '5,20p' "$SLHDSA_DIR/LICENSE" | sed 's/^/ * /; s/ *$//'
	echo " */"
	cat <<'EOF'

#include <sys/types.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "crypto_api.h"

EOF

	echo "/* from slh_sys.h */"
	sed -e '/^#include/d' -e '/^# *include/d' "$SLHDSA_DIR/slh_sys.h"
	echo

	echo "/* from plat_local.h */"
	sed -e '/^#include/d' -e '/^# *include/d' "$SLHDSA_DIR/plat_local.h" | \
	perl -0777 -pe '
	    s/^\s*static SLH_INLINE uint\d+_t rev8_be64.*?^\s*\}$//gms;
	    s/^\s*static SLH_INLINE uint\d+_t rol32.*?^\s*\}$//gms;
	    s/^\s*static SLH_INLINE uint\d+_t rol64.*?^\s*\}$//gms;
	    s/^\s*static SLH_INLINE uint\d+_t ror64.*?^\s*\}$//gms;
	    s/^\s*static SLH_INLINE uint\d+_t andn32.*?^\s*\}$//gms;
	    s/^\s*static SLH_INLINE uint\d+_t andn64.*?^\s*\}$//gms;
	    s/^\s*static SLH_INLINE uint\d+_t get32u_le.*?^\s*\}$//gms;
	    s/^\s*static SLH_INLINE uint\d+_t get64u_le.*?^\s*\}$//gms;
	    s/^\s*static SLH_INLINE uint\d+_t get16u_be.*?^\s*\}$//gms;
	    s/^\s*static SLH_INLINE uint\d+_t get32u_be.*?^\s*\}$//gms;
	    s/^\s*static SLH_INLINE uint\d+_t get64u_be.*?^\s*\}$//gms;
	    s/^\s*static SLH_INLINE void put16u_le.*?^\s*\}$//gms;
	    s/^\s*static SLH_INLINE void put32u_le.*?^\s*\}$//gms;
	    s/^\s*static SLH_INLINE void put64u_le.*?^\s*\}$//gms;
	    s/^\s*static SLH_INLINE void put16u_be.*?^\s*\}$//gms;
	    s/^\s*static SLH_INLINE void put32u_be.*?^\s*\}$//gms;
	    s/^\s*static SLH_INLINE void put64u_be.*?^\s*\}$//gms;
	'
	echo

	echo "/* from slh_param.h */"
	sed -e '/^#include/d' -e '/^# *include/d' "$SLHDSA_DIR/slh_param.h"
	echo

	echo "/* from sha2_api.h (SHA2-256 subset) */"
	sed -e '/^#include/d' -e '/^# *include/d' "$SLHDSA_DIR/sha2_api.h" | \
	perl -0777 -pe '
	    s/__contract__\s*(\((?:[^()]++|(?1))*\))//g;
	    s/^\s*void sha2_(?:224|384|512)[^\n]*;\n//mg;
	    s/^\s*(?:\/\*[^\n]*\*\/\s*\n)?\s*void sha2_256\([^\n]*;\n//mg;
	    s/^\s*(?:\/\*[^\n]*sha2_[^\n]*\*\/\n)?\s*void sha2_512_224[^\n]*(?:\n[^\n]*;)?\n//mg;
	    s/^\s*#define sha2_(?:224|384|512)[^\n]*\n//mg;
	    s/^\s*typedef struct\s*\{\s*uint64_t s\[8 \+ 24\];\s*size_t i, len;\s*\}\s*sha2_512_t;\s*\n//ms;
	    s/^\s*typedef sha2_(?:256_t sha2_224_t|512_t sha2_384_t);\s*\n//mg;
	    s/^\s*\/\* SHA2-(?:224|384|512)[^*]*\*\/\s*\n\s*(?:\/\*[^*]*\*\/\s*\n)?\s*void sha2_(?:224|384|512)[^;]*;\s*\n//msg;
	    s/^(\s*)void sha2_256/$1static void sha2_256/mg;
	    s/^(\s*void sha2_256_init\([^)]*\))\s*;/$1;/mg;
	'
	echo

	echo "/* from slh_var.h */"
	sed -e '/^#include/d' -e '/^# *include/d' "$SLHDSA_DIR/slh_var.h" | \
	perl -0777 -pe '
	    s/^\s*sha2_512_t sha2_512_pk_seed;\s*\n//m;
	    s/^size_t slh_do_sign[^\n]*;\n//m;
	'
	echo

	echo "/* from slh_adrs.h */"
	sed -e '/^#include/d' -e '/^# *include/d' "$SLHDSA_DIR/slh_adrs.h" | \
	perl -0777 -pe '
	    s/__contract__\s*(\((?:[^()]++|(?1))*\))//g;
	    s/^\/\* === Get key pair Address.*?^\}\n//gms;
	    s/^\/\* === Get FORS tree index.*?^\}\n//gms;
	    s/^static SLH_INLINE uint32_t adrs_get_type.*?\}\n//gms;
	'
	echo

	echo "/* from sha2_256.c (SHA2-256 subset) */"
	sed -e '/^#include/d' -e '/^# *include/d' "$SLHDSA_DIR/sha2_256.c" | \
	perl -0777 -pe '
	    s/__contract__\s*(\((?:[^()]++|(?1))*\))//g;
	    s/^void sha2_224_init\(.*?^\}\n//ms;
	    s/^\/\* SHA-224\/256 public single-call interfaces \*\/[\s\S]*\z//m;
	    s/^void (sha2_256_[a-z0-9_]+\()/static void $1/mg;
	'
	echo

	echo "/* from slh_sha2.c (SLH-DSA-SHA2-128f subset) */"
	sed -e '/^#include/d' -e '/^# *include/d' "$SLHDSA_DIR/slh_sha2.c" | \
	perl -0777 -pe '
	    s/^\/\* Cat 3, 5: Hmsg.*?^static void sha2_512_h_msg\(.*?^\}\n//ms;
	    s/^static void sha2_512_adrsc\(.*?^\}\n//ms;
	    s/^\/\* Cat 3, 5: PRFmsg.*?^static void sha2_512_prf_msg\(.*?^\}\n//ms;
	    s/^\/\* Cat 3, 5: Tl.*?^static void sha2_512_tl\(.*?^\}\n//ms;
	    s/^\/\* Cat 3, 5: H\(.*?^static void sha2_512_h\(.*?^\}\n//ms;
	    s/\n\s*if \(n > 16\)\s*\{[^}]*\}\n/\n/s;
	    s/(sha2_256_compress\(sha2\.s\);\s*\n\s*memcpy\(h, sha2\.s, n\);\s*\n\})/"sha2_256_compress(sha2.s);\n  memcpy(h, sha2.s, n);\n  explicit_bzero(\&sha2, sizeof(sha2));\n}"/e;
	    s/(sha2_256_final_len\(&sha2, h, n\);\s*\n\})/"sha2_256_final_len(\&sha2, h, n);\n  explicit_bzero(\&sha2, sizeof(sha2));\n  explicit_bzero(pad, sizeof(pad));\n  explicit_bzero(buf, sizeof(buf));\n}"/e;
	    s/^const slh_param_t slh_dsa_sha2_128s = \{.*?\};\n//ms;
	    s/^\/\* 10\.3\.[\s\S]*\z//m;
	    s/^const slh_param_t slh_dsa_sha2_128f =/static const slh_param_t slh_dsa_sha2_128f =/m;
	'
	echo

	echo "/* from slh_dsa.c (SLH-DSA pure subset) */"
	sed -e '/^#include/d' -e '/^# *include/d' "$SLHDSA_DIR/slh_dsa.c" | \
	perl -0777 -pe '
	    s/^\/\* Return standard identifier string.*?^const char \*slh_alg_id\(.*?\}\n//ms;
	    s/^\/\* Return public \(verification\) key size.*?^size_t slh_pk_sz\(.*?\}\n//ms;
	    s/^\/\* Return private \(signing\) key size.*?^size_t slh_sk_sz\(.*?\}\n//ms;
	    s/^\/\* === Generates an SLH-DSA key pair\. \*\/\n\/\* Algorithm 21: slh_keygen\(\) \*\/\s*\nint slh_keygen\(.*?^\}\n//ms;
	    s/^\/\* Algorithm 19: slh_sign_internal\(.*?^size_t slh_sign_internal\(.*?^\}\n//ms;
	    s/^\/\* Algorithm 20: slh_verify_internal\(.*?^int slh_verify_internal\(.*?^\}\n//ms;
	    s/^(size_t|int) (slh_sig_sz|slh_keygen_internal|slh_sign|slh_verify)\(/static $1 $2(/mg;
	    s/(memcpy\(sk \+ 3 \* n, pk \+ n, n\);\s*\/\* PK\.root in sk \*\/\s*\n\s*return 0;)/$1 =~ s!return 0;!explicit_bzero(\&var, sizeof(var));\n  return 0;!r/e;
	    s/(sig_sz \+= slh_sign_digest\(&var, sig \+ sig_sz, digest\);\s*\n\s*return sig_sz;)/$1 =~ s!return sig_sz;!explicit_bzero(\&var, sizeof(var));\n  explicit_bzero(digest, sizeof(digest));\n  return sig_sz;!r/e;
	'
	echo

	cat <<'EOF'
/* OpenSSH crypto_api.h interface for SLH-DSA-SHA2-128f */

int
crypto_sign_slh_dsa_sha2_128f_keypair_seeded(
    uint8_t pk[SLH_DSA_SHA2_128F_PUBLICKEYBYTES],
    uint8_t sk[SLH_DSA_SHA2_128F_SECRETKEYBYTES],
    const uint8_t seed[SLH_DSA_SHA2_128F_KEYPAIRSEEDBYTES])
{
	return slh_keygen_internal(sk, pk, seed,
	    seed + SLH_DSA_SHA2_128F_SIGNSEEDBYTES,
	    seed + 2 * SLH_DSA_SHA2_128F_SIGNSEEDBYTES,
	    &slh_dsa_sha2_128f);
}

int
crypto_sign_slh_dsa_sha2_128f_keypair(
    uint8_t pk[SLH_DSA_SHA2_128F_PUBLICKEYBYTES],
    uint8_t sk[SLH_DSA_SHA2_128F_SECRETKEYBYTES])
{
	uint8_t seed[SLH_DSA_SHA2_128F_KEYPAIRSEEDBYTES];
	int ret;

	arc4random_buf(seed, sizeof(seed));
	ret = crypto_sign_slh_dsa_sha2_128f_keypair_seeded(pk, sk, seed);
	explicit_bzero(seed, sizeof(seed));
	return ret;
}

int
crypto_sign_slh_dsa_sha2_128f_seeded(
    uint8_t sig[SLH_DSA_SHA2_128F_SIGBYTES],
    const uint8_t *msg, size_t msglen,
    const uint8_t sk[SLH_DSA_SHA2_128F_SECRETKEYBYTES],
    const uint8_t *seed)
{
	if (slh_sign(sig, msg, msglen, NULL, 0, sk, seed,
	    &slh_dsa_sha2_128f) != SLH_DSA_SHA2_128F_SIGBYTES)
		return -1;
	return 0;
}

int
crypto_sign_slh_dsa_sha2_128f(
    uint8_t sig[SLH_DSA_SHA2_128F_SIGBYTES],
    const uint8_t *msg, size_t msglen,
    const uint8_t sk[SLH_DSA_SHA2_128F_SECRETKEYBYTES])
{
	uint8_t seed[SLH_DSA_SHA2_128F_SIGNSEEDBYTES];
	int ret;

	arc4random_buf(seed, sizeof(seed));
	ret = crypto_sign_slh_dsa_sha2_128f_seeded(sig, msg, msglen, sk, seed);
	explicit_bzero(seed, sizeof(seed));
	return ret;
}

int
crypto_sign_slh_dsa_sha2_128f_verify(
    const uint8_t sig[SLH_DSA_SHA2_128F_SIGBYTES],
    const uint8_t *msg, size_t msglen,
    const uint8_t pk[SLH_DSA_SHA2_128F_PUBLICKEYBYTES])
{
	if (slh_verify(msg, msglen, sig, SLH_DSA_SHA2_128F_SIGBYTES,
	    NULL, 0, pk, &slh_dsa_sha2_128f) != 1)
		return -1;
	return 0;
}
EOF
) | sed -e 's/[[:space:]]*$//' > "$NEW"

cat > "$CHECK_C" <<'EOF'
#include <err.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto_api.h"

static int
hexval(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	errx(1, "invalid hex digit");
}

static void
unhex(uint8_t *out, size_t outlen, const char *hex)
{
	size_t i;

	if (strlen(hex) != outlen * 2)
		errx(1, "unexpected hex length");
	for (i = 0; i < outlen; i++)
		out[i] = (hexval(hex[i * 2]) << 4) | hexval(hex[i * 2 + 1]);
}

int
main(void)
{
	/* NIST ACVP FIPS 205 keyGen SLH-DSA-SHA2-128f tcId=21 */
	static const char seedhex[] =
	    "c42bcb3b5a6f331f5cce899253c6d9e2"
	    "9ff2b7ead7a04bab1794db8cc659c3b4"
	    "a868f1bd5debc12d4c9fad66aabd0a94";
	static const char wantpkhex[] =
	    "a868f1bd5debc12d4c9fad66aabd0a94"
	    "b546df247be4c457f3d467cdfcfabd39";
	static const char wantskhex[] =
	    "c42bcb3b5a6f331f5cce899253c6d9e2"
	    "9ff2b7ead7a04bab1794db8cc659c3b4"
	    "a868f1bd5debc12d4c9fad66aabd0a94"
	    "b546df247be4c457f3d467cdfcfabd39";
	static const char head32hex[] =
	    "7d41d8491ab42cbfc9de23f7c8697571"
	    "0c821787ce5c46584367b95cd39c730e";
	static const char tail32hex[] =
	    "ef8c24433feeaa371e4f6bda2c3c8768"
	    "9976c0214782db8592cf884f9992b898";
	static const uint8_t msg[] = "OpenSSH SLH-DSA-SHA2-128f KAT";
	uint8_t seed[SLH_DSA_SHA2_128F_KEYPAIRSEEDBYTES];
	uint8_t pk[SLH_DSA_SHA2_128F_PUBLICKEYBYTES];
	uint8_t sk[SLH_DSA_SHA2_128F_SECRETKEYBYTES];
	uint8_t wantpk[SLH_DSA_SHA2_128F_PUBLICKEYBYTES];
	uint8_t wantsk[SLH_DSA_SHA2_128F_SECRETKEYBYTES];
	uint8_t head32[32], tail32[32];
	uint8_t sig[SLH_DSA_SHA2_128F_SIGBYTES];
	uint8_t sig2[SLH_DSA_SHA2_128F_SIGBYTES];
	uint8_t rpk[SLH_DSA_SHA2_128F_PUBLICKEYBYTES];
	uint8_t rsk[SLH_DSA_SHA2_128F_SECRETKEYBYTES];
	uint8_t badmsg[sizeof(msg) - 1];

	unhex(seed, sizeof(seed), seedhex);
	unhex(wantpk, sizeof(wantpk), wantpkhex);
	unhex(wantsk, sizeof(wantsk), wantskhex);
	unhex(head32, sizeof(head32), head32hex);
	unhex(tail32, sizeof(tail32), tail32hex);

	if (crypto_sign_slh_dsa_sha2_128f_keypair_seeded(pk, sk, seed) != 0 ||
	    memcmp(pk, wantpk, sizeof(pk)) != 0 ||
	    memcmp(sk, wantsk, sizeof(sk)) != 0)
		errx(1, "keypair KAT failed");
	if (crypto_sign_slh_dsa_sha2_128f_seeded(sig, msg, sizeof(msg) - 1,
	    sk, NULL) != 0)
		errx(1, "deterministic sign KAT failed");
	if (memcmp(sig, head32, sizeof(head32)) != 0 ||
	    memcmp(sig + sizeof(sig) - sizeof(tail32), tail32,
	    sizeof(tail32)) != 0)
		errx(1, "deterministic signature head/tail mismatch");
	if (crypto_sign_slh_dsa_sha2_128f_verify(sig, msg, sizeof(msg) - 1,
	    pk) != 0)
		errx(1, "deterministic verify KAT failed");

	/* Corrupt signature & message negative checks */
	sig[10] ^= 0x01;
	if (crypto_sign_slh_dsa_sha2_128f_verify(sig, msg, sizeof(msg) - 1,
	    pk) == 0)
		errx(1, "corrupt signature accepted");
	sig[10] ^= 0x01;
	memcpy(badmsg, msg, sizeof(badmsg));
	badmsg[0] ^= 0x01;
	if (crypto_sign_slh_dsa_sha2_128f_verify(sig, badmsg, sizeof(badmsg),
	    pk) == 0)
		errx(1, "modified message accepted");

	/* Hedged keygen & sign smoke test */
	if (crypto_sign_slh_dsa_sha2_128f_keypair(rpk, rsk) != 0 ||
	    crypto_sign_slh_dsa_sha2_128f(sig, msg, sizeof(msg) - 1, rsk) != 0 ||
	    crypto_sign_slh_dsa_sha2_128f(sig2, msg, sizeof(msg) - 1, rsk) != 0 ||
	    crypto_sign_slh_dsa_sha2_128f_verify(sig, msg, sizeof(msg) - 1, rpk) != 0 ||
	    crypto_sign_slh_dsa_sha2_128f_verify(sig2, msg, sizeof(msg) - 1, rpk) != 0)
		errx(1, "hedged sign/verify smoke failed");
	if (memcmp(sig, sig2, sizeof(sig)) == 0)
		errx(1, "hedged signatures unexpectedly identical");

	return 0;
}
EOF

cd "$SCRIPT_DIR"
${CC:-cc} -Wall -Wextra -Wpointer-arith -Wuninitialized -Wsign-compare \
    -fno-strict-aliasing -ftrapv -Werror -O2 \
    -I. -Iopenbsd-compat -DHAVE_CONFIG_H -x c -c "$NEW" -o "$OBJ"
globals=$(nm -g "$OBJ" | \
    grep -E "^([0-9a-fA-F]+)?[[:space:]]+T[[:space:]]" | \
    awk '{ print $3}' | sort)
expected='crypto_sign_slh_dsa_sha2_128f
crypto_sign_slh_dsa_sha2_128f_keypair
crypto_sign_slh_dsa_sha2_128f_keypair_seeded
crypto_sign_slh_dsa_sha2_128f_seeded
crypto_sign_slh_dsa_sha2_128f_verify'
test "$globals" = "$expected" || {
	echo "unexpected global symbols in slh-dsa.c:" >&2
	echo "$globals" >&2
	exit 1
}

LIBS=""
test -f openbsd-compat/libopenbsd-compat.a && LIBS="openbsd-compat/libopenbsd-compat.a"
${CC:-cc} -Wall -Wextra -Werror -O2 -I. -Iopenbsd-compat -DHAVE_CONFIG_H \
    "$CHECK_C" "$OBJ" $LIBS -o "$CHECK"
"$CHECK"
mv "$NEW" "$OUT"
echo "slh-dsa.c OK (slhdsa-c $SLHDSA_REVISION)" >&2
