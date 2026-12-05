/*  $OpenBSD$ */

/* Extracted from slhdsa-c revision dbfe42e6b0268ba31d568166550ee5bffa3be67d (SLH-DSA-SHA2-128f only) */

/*
 * ISC license
 * -----------
 *
 * Copyright (c) The slhdsa-c project authors
 *
 * Permission to use, copy, modify, and/or distribute this software for any purpose
 * with or without fee is hereby granted, provided that the above copyright notice
 * and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH
 * REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND
 * FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT,
 * INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS
 * OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER
 * TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF
 * THIS SOFTWARE.
 */

#include <sys/types.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "crypto_api.h"

/* from slh_sys.h */
/*
 * Copyright (c) The mlkem-native project authors
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

#ifndef SLH_SYS_H
#define SLH_SYS_H

/* Try to find endianness, if not forced through CFLAGS already */
#if !defined(SLH_SYS_LITTLE_ENDIAN) && !defined(SLH_SYS_BIG_ENDIAN)
#if defined(__BYTE_ORDER__)
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define SLH_SYS_LITTLE_ENDIAN
#elif __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define SLH_SYS_BIG_ENDIAN
#else
#error "__BYTE_ORDER__ defined, but don't recognize value."
#endif
#endif /* __BYTE_ORDER__ */

/* MSVC does not define __BYTE_ORDER__. However, MSVC only supports
 * little endian x86, x86_64, and AArch64. It is, hence, safe to assume
 * little endian. */
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_AMD64) || \
                          defined(_M_IX86) || defined(_M_ARM64))
#define SLH_SYS_LITTLE_ENDIAN
#endif

#endif /* !SLH_SYS_LITTLE_ENDIAN && !SLH_SYS_BIG_ENDIAN */

/*
 * C90 does not have the inline compiler directive yet.
 * We don't use it in C90 builds.
 * However, in that case the compiler warns about some inline functions in
 * header files not being used in every compilation unit that includes that
 * header. To work around it we silence that warning in that case using
 * __attribute__((unused)).
 */

/* Do not use inline for C90 builds*/
#if !defined(SLH_INLINE)
#if !defined(inline)
#if defined(_MSC_VER)
#define SLH_INLINE __inline
/* Don't combine __inline and __forceinline */
#define SLH_ALWAYS_INLINE __forceinline
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 199901L
#define SLH_INLINE inline
#define SLH_ALWAYS_INLINE SLH_INLINE __attribute__((always_inline))
#else
#define SLH_INLINE __attribute__((unused))
#define SLH_ALWAYS_INLINE SLH_INLINE
#endif

#else /* !inline */
#define SLH_INLINE inline
#define SLH_ALWAYS_INLINE SLH_INLINE __attribute__((always_inline))
#endif /* inline */
#endif /* !SLH_INLINE */

/*
 * Constant-time testing with valgrind: secret data is marked as undefined,
 * so that valgrind reports any branch or memory access depending on it.
 * Values that are public by design are declassified when they are computed.
 */
#if defined(SLH_CONFIG_CT_TESTING_ENABLED)
#define SLH_CT_TESTING_SECRET(ptr, len) \
  VALGRIND_MAKE_MEM_UNDEFINED((ptr), (len))
#define SLH_CT_TESTING_DECLASSIFY(ptr, len) \
  VALGRIND_MAKE_MEM_DEFINED((ptr), (len))
#else /* SLH_CONFIG_CT_TESTING_ENABLED */
#define SLH_CT_TESTING_SECRET(ptr, len) \
  do                                    \
  {                                     \
  } while (0)
#define SLH_CT_TESTING_DECLASSIFY(ptr, len) \
  do                                        \
  {                                         \
  } while (0)
#endif /* !SLH_CONFIG_CT_TESTING_ENABLED */

#endif /* SLH_SYS_H */

/* from plat_local.h */
/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === Localization affecting all implementations can be inserted here. */

#ifndef _PLAT_LOCAL_H_
#define _PLAT_LOCAL_H_

#ifdef __cplusplus
extern "C"
{
#endif


#ifndef PLAT_VERS_STR
#define PLAT_VERS_STR "dev version"
#define PLAT_VERS_MAJ 0
#define PLAT_VERS_MIN 0
#endif

  /* === platform detection logic */

#ifndef PLAT_XLEN

#if defined(__riscv)

#define PLAT_XLEN __riscv_xlen
#if defined(__riscv_vector)
#define PLAT_ARCH_RVV
#define PLAT_ARCH_STR "PLAT_ARCH_RVV"
#elif (__riscv_xlen == 32)
#define PLAT_ARCH_RV32
#define PLAT_ARCH_STR "PLAT_ARCH_RV32"
#else
#define PLAT_ARCH_RV64
#define PLAT_ARCH_STR "PLAT_ARCH_RV64"
#endif

#elif defined(__arm__)
#define PLAT_XLEN 32
#define PLAT_ARCH_STR "PLAT_ARCH_ARM32"
#define PLAT_ARCH_ARM32

#elif defined(__aarch64__)
#define PLAT_XLEN 64
#define PLAT_ARCH_STR "PLAT_ARCH_ARM64"
#define PLAT_ARCH_ARM64

#elif defined(__i386__)
#define PLAT_XLEN 32
#define PLAT_ARCH_STR "PLAT_ARCH_IA32"
#define PLAT_ARCH_IA32

#elif defined(__x86_64__)
#define PLAT_XLEN 64
#define PLAT_ARCH_STR "PLAT_ARCH_X64"
#define PLAT_ARCH_X64

#elif (__WORDSIZE == 32)
#define PLAT_XLEN 32
#define PLAT_ARCH_STR "PLAT_ARCH_GEN32"
#define PLAT_ARCH_GEN32

#else
/* fallback for everything */
#define PLAT_XLEN 64
#define PLAT_ARCH_STR "PLAT_ARCH_GEN64"
#define PLAT_ARCH_GEN64
#endif

/* PLAT_XLEN signals that the rest of the macros are defined too */
#endif

/* === Assume-Assert checks */

/* No-op for production */
#ifndef __CPROVER__

#ifndef XDEBUG
#define XASSERT(x)
#define XASSUME(x)
#define XTMPVAR(x)

/* Runtime checks in debug build */
#else
#define XASSERT(x) assert(x)
#define XASSUME(x) assert(x)
#define XTMPVAR(x) x
/* XDEBUG */
#endif

/* For CBMC (formal checks) */
#else
#define XASSERT(x) assert(x)
#define XASSUME(x) __CPROVER_assume(x)
#define XTMPVAR(x) x
#define XPROOFS
#endif /* __CPROVER__ */

  /* revert if not big endian */

#if defined(SLH_SYS_LITTLE_ENDIAN)

  /* RISC-V: grev(x, 0x18) or rev8 */
  static SLH_INLINE uint32_t rev8_be32(uint32_t x)
  {
    return ((x & 0xFF000000) >> 24) | ((x & 0x00FF0000) >> 8) |
           ((x & 0x0000FF00) << 8) | ((x & 0x000000FF) << 24);
  }

  /* RISC-V: grev(x, 0x38) or rev8(x) */


#else

/* Portable versions that do not depend on the endianness of the host:
 * read the bytes of the argument in memory order and assemble the
 * result in big-endian order. */
static SLH_INLINE uint32_t rev8_be32(uint32_t x)
{
  const uint8_t *p = (const uint8_t *)&x;
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}


#endif

  /* rotate left */


  /* rotate right (RISC-V ROR or RORI) */

  static SLH_INLINE uint32_t ror32(uint32_t x, uint32_t n)
  {
    return (x >> n) | (x << (32 - n));
  }


  /* and with negate (RISC-V ANDN) */


  /* big-endian loads and stores (unaligned) */


#ifdef __cplusplus
}
#endif

/* _PLAT_LOCAL_H_ */
#endif

/* from slh_param.h */
/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === Internal parameter definition structure. */

#ifndef _SLH_PARAM_H_
#define _SLH_PARAM_H_


/* address */
typedef union
{
  uint8_t u8[32];
  uint32_t u32[8];
} adrs_t;

/* Parameter sets */

#ifndef _SLH_DSA_H_
typedef struct slh_param_s slh_param_t;
#endif
typedef struct slh_var_s slh_var_t;

/* used to indicate _internal mode */
#define SLH_CTX_SZ_NO_CONTEXT 0x100

struct slh_param_s
{
  const char *alg_id; /* Algorithm name */

  /* core parameters */
  uint32_t n;    /* Security level / hash size { 16,24,32 }. */
  uint32_t h;    /* Bits h used to select FORS key. */
  uint32_t d;    /* Number of hypertree layers d. */
  uint32_t hp;   /* Merkle tree height h' (XMSS). */
  uint32_t a;    /* String length t = 2**a (FORS). */
  uint32_t k;    /* Number of indices (FORS). */
  uint32_t lg_w; /* Number of bits in chain index (WOTS+) */
  uint32_t m;    /* Length in bytes of message digest. */

  /* hash function instantation */
  void (*mk_var)(slh_var_t *var, const uint8_t *pk, const uint8_t *sk,
                 const slh_param_t *prm);
  void (*chain)(slh_var_t *var, uint8_t *tmp, const uint8_t *x, uint32_t i,
                uint32_t s);
  void (*wots_chain)(slh_var_t *var, uint8_t *tmp, uint32_t s);
  void (*fors_hash)(slh_var_t *var, uint8_t *tmp, uint32_t s);
  void (*h_msg)(slh_var_t *var, uint8_t *h, const uint8_t *r, const uint8_t *m,
                size_t m_sz, const uint8_t *ctx, size_t ctx_sz);
  void (*prf)(slh_var_t *var, uint8_t *h);
  void (*prf_msg)(slh_var_t *var, uint8_t *h, const uint8_t *opt_rand,
                  const uint8_t *m, size_t m_sz, const uint8_t *ctx,
                  size_t ctx_sz);
  void (*h_f)(slh_var_t *var, uint8_t *h, const uint8_t *m1);
  void (*h_h)(slh_var_t *var, uint8_t *h, const uint8_t *m1, const uint8_t *m2);
  void (*h_t)(slh_var_t *var, uint8_t *h, const uint8_t *m, size_t m_sz);
};

/* _SLH_PARAM_H_ */
#endif

/* from sha2_api.h (SHA2-256 subset) */
/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === FIPS 180-4 (SHA-2) -- traditional "MD" type hash API interface. */

#ifndef _SHA2_API_H_
#define _SHA2_API_H_

#ifdef __cplusplus
extern "C"
{
#endif


  /* === Single-call hash wrappers === */

  /* SHA2-224: Compute 28-byte hash to "md" from "m" which has "m_sz" bytes. */

  /* SHA2-384: Compute 48-byte hash to "md" from "m" which has "m_sz" bytes. */

  /* SHA2-512: Compute 64-byte hash to "md" from "m" which has "m_sz" bytes. */

  /* SHA2-512/224: Compute 64-byte hash to "md" from "m" which has "m_sz" */
  /* bytes. */

  /* SHA2-512/256: Compute 64-byte hash to "md" from "m" which has "m_sz" */
  /* bytes. */

  /* === incremental interface === */

  typedef struct
  {
    uint32_t s[8 + 24];
    size_t i, len;
  } sha2_256_t;
  /* shaNNN_init(var): Initialize context for hashing. */
  static void sha2_256_init(sha2_256_t *sha)
  ;

  /* shaNNN_update(var, m, m_sz): Include "m" of "m_sz" bytes in hash. */
  static void sha2_256_update(sha2_256_t *sha, const uint8_t *m, size_t m_sz);

  /* shaNNN_final(var, h): Finalize hash to "h", and clear the state. */
  static void sha2_256_final_len(sha2_256_t *sha, uint8_t *h, size_t hlen);
#define sha2_256_final(sha, h) sha2_256_final_len(sha, h, 32)

  /* final padding */
  static void sha2_256_final_pad(sha2_256_t *sha);

  /* copy state */
  static void sha2_256_copy(sha2_256_t *dst, const sha2_256_t *src);

  /* compression functions */
  static void sha2_256_compress(void *v);

#ifdef __cplusplus
}
#endif

#endif /* _SHA2_API_H_ */

/* from slh_var.h */
/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === Internal parameter definition structure. */

#ifndef _SLH_VAR_H_
#define _SLH_VAR_H_


/* some structural sizes */

#ifdef SLH_EXPERIMENTAL

/* a and hp adjusted to facilitate experimental parameter sets */
#define SLH_MAX_N 32
#define SLH_MAX_LEN (2 * SLH_MAX_N + 3)
#define SLH_MAX_K 35
#define SLH_MAX_HP 20
#define SLH_MAX_A 24
#define SLH_MAX_M 49

#else /* !SLH_EXPERIMENTAL */

/* maximum parameter sizes for FIPS 205 parameters */
#define SLH_MAX_N 32
#define SLH_MAX_LEN (2 * SLH_MAX_N + 3)
#define SLH_MAX_K 35
#define SLH_MAX_HP 9
#define SLH_MAX_A 14
#define SLH_MAX_M 49

#endif

/* context */
struct slh_var_s
{
  const slh_param_t *prm;
  uint8_t sk_seed[SLH_MAX_N];
  uint8_t sk_prf[SLH_MAX_N];
  uint8_t pk_seed[SLH_MAX_N];
  uint8_t pk_root[SLH_MAX_N];

  adrs_t *adrs;  /* regular pointer */
  adrs_t t_adrs; /* local ADRS buffer */

  /* precomputed values */
  sha2_256_t sha2_256_pk_seed;
};

/* === Lower-level functions */

/* Core signing function (of a randomized digest) with initialized context. */

/* _SLH_VAR_H_ */
#endif

/* from slh_adrs.h */
/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === Internal ADRS manipulation functions (FIPS 205 Section 4.3) */

#ifndef _SLH_ADRS_H_
#define _SLH_ADRS_H_


/* ADRS type constants */

#define ADRS_WOTS_HASH 0
#define ADRS_WOTS_PK 1
#define ADRS_TREE 2
#define ADRS_FORS_TREE 3
#define ADRS_FORS_ROOTS 4
#define ADRS_WOTS_PRF 5
#define ADRS_FORS_PRF 6

/* Algorithm 1: toInt(x, n) */

static SLH_INLINE uint64_t slh_toint(const uint8_t *x, unsigned n)
{
  unsigned i;
  uint64_t t;

  if (n == 0)
  {
    return 0;
  }
  t = (uint64_t)x[0];
  for (i = 1; i < n; i++)
  {
    t <<= 8;
    t += (uint64_t)x[i];
  }
  return t;
}

/* Algorithm 2: toByte(x, n) */

static SLH_INLINE void slh_tobyte(uint8_t *x, uint64_t t, unsigned n)
{
  unsigned i;

  if (n == 0)
  {
    return;
  }
  for (i = n - 1; i > 0; i--)
  {
    x[i] = (uint8_t)(t & 0xFF);
    t >>= 8;
  }
  x[0] = (uint8_t)t;
}

/* === Clear / initialize */
static SLH_INLINE void adrs_zero(slh_var_t *var)
{
  var->adrs->u32[0] = 0;
  var->adrs->u32[1] = 0;
  var->adrs->u32[2] = 0;
  var->adrs->u32[3] = 0;
  var->adrs->u32[4] = 0;
  var->adrs->u32[5] = 0;
  var->adrs->u32[6] = 0;
  var->adrs->u32[7] = 0;
}

/* === Set layer address. */
static SLH_INLINE void adrs_set_layer_address(slh_var_t *var, uint32_t x)
{
  var->adrs->u32[0] = rev8_be32(x);
}

/* === Set tree addresss. */
static SLH_INLINE void adrs_set_tree_address(slh_var_t *var, uint64_t x)
{
  /* bytes a[4:8] of tree address are always zero */
  var->adrs->u32[2] = rev8_be32(x >> 32);
  var->adrs->u32[3] = rev8_be32(x & 0xFFFFFFFF);
}

/* === Set key pair Address. */
static SLH_INLINE void adrs_set_key_pair_address(slh_var_t *var, uint32_t x)
{
  var->adrs->u32[5] = rev8_be32(x);
}


/* === Set FORS tree height. */
static SLH_INLINE void adrs_set_tree_height(slh_var_t *var, uint32_t x)
{
  var->adrs->u32[6] = rev8_be32(x);
}

/* === Set WOTS+ chain address. */
static SLH_INLINE void adrs_set_chain_address(slh_var_t *var, uint32_t x)
{
  var->adrs->u32[6] = rev8_be32(x);
}

/* === Set FORS tree index. */
static SLH_INLINE void adrs_set_tree_index(slh_var_t *var, uint32_t x)
{
  var->adrs->u32[7] = rev8_be32(x);
}


/* === Set WOTS+ hash address. */
static SLH_INLINE void adrs_set_hash_address(slh_var_t *var, uint32_t x)

{
  var->adrs->u32[7] = rev8_be32(x);
}

static SLH_INLINE void adrs_set_type(slh_var_t *var, uint32_t y)
{
  var->adrs->u32[4] = rev8_be32(y);
}


/* === "Function ADRS.setTypeAndClear(Y) for addresses sets the type */
/* of the ADRS to Y and sets the final 12 bytes of the ADRS to zero." */
static SLH_INLINE void adrs_set_type_and_clear(slh_var_t *var, uint32_t y)
{
  var->adrs->u32[4] = rev8_be32(y);
  var->adrs->u32[5] = 0;
  var->adrs->u32[6] = 0;
  var->adrs->u32[7] = 0;
}

static SLH_INLINE void adrs_set_type_and_clear_not_kp(slh_var_t *var, uint32_t y)
{
  var->adrs->u32[4] = rev8_be32(y);
  var->adrs->u32[6] = 0;
  var->adrs->u32[7] = 0;
}

/* === Compressed 22-byte address ADRSc used with SHA-2. */
static SLH_INLINE void adrsc_22(const slh_var_t *var, uint8_t *ac)
{
  int i;
  ac[0] = var->adrs->u8[3];
  for (i = 0; i < 8; i++)
  {
    ac[i + 1] = var->adrs->u8[i + 8];
  }
  for (i = 0; i < 13; i++)
  {
    ac[i + 9] = var->adrs->u8[i + 19];
  }
}

/* _SLH_ADRS_H_ */
#endif

/* from sha2_256.c (SHA2-256 subset) */
/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === FIPS 180-4 SHA2-256 / Portable C Implementation */


#ifdef SLH_EXPERIMENTAL
uint64_t sha2_256_compress_count = 0; /* instrumentation */
#endif

/* processing step, sets "d" and "h" as a function of all 8 inputs */
/* and message schedule "mi", round constant "ki" */
#define STEP_SHA256_R(a, b, c, d, e, f, g, h, mi, ki) \
  {                                                   \
    h += (g ^ (e & (f ^ g))) + mi + ki +              \
         (ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25)); \
    d += h;                                           \
    h += (((a | c) & b) | (c & a)) +                  \
         (ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22)); \
  }

/* keying step, sets x0 as a function of 4 inputs */
#define STEP_SHA256_K(x0, x1, x9, xe)                       \
  {                                                         \
    x0 += x9 + (ror32(x1, 7) ^ ror32(x1, 18) ^ (x1 >> 3)) + \
          (ror32(xe, 17) ^ ror32(xe, 19) ^ (xe >> 10));     \
  }

static void sha2_256_compress(void *v)
{
  /* 4.2.2 SHA-224 and SHA-256 Constants */

  const uint32_t ck[64] = {
      0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
      0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
      0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
      0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
      0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147,
      0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
      0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
      0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
      0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A,
      0x5B9CCA4F, 0x682E6FF3, 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
      0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2};

  uint32_t a, b, c, d, e, f, g, h;
  uint32_t m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, ma, mb, mc, md, me, mf;

  uint32_t *sp = (uint32_t *)v;
  const uint32_t *mp = sp + 8;
  const uint32_t *kp = ck;

#ifdef SLH_EXPERIMENTAL
  sha2_256_compress_count++; /* instrumentation */
#endif

  a = sp[0] = rev8_be32(sp[0]);
  b = sp[1] = rev8_be32(sp[1]);
  c = sp[2] = rev8_be32(sp[2]);
  d = sp[3] = rev8_be32(sp[3]);
  e = sp[4] = rev8_be32(sp[4]);
  f = sp[5] = rev8_be32(sp[5]);
  g = sp[6] = rev8_be32(sp[6]);
  h = sp[7] = rev8_be32(sp[7]);

  /* load and reverse bytes (if needed) */

  m0 = rev8_be32(mp[0]);
  m1 = rev8_be32(mp[1]);
  m2 = rev8_be32(mp[2]);
  m3 = rev8_be32(mp[3]);
  m4 = rev8_be32(mp[4]);
  m5 = rev8_be32(mp[5]);
  m6 = rev8_be32(mp[6]);
  m7 = rev8_be32(mp[7]);
  m8 = rev8_be32(mp[8]);
  m9 = rev8_be32(mp[9]);
  ma = rev8_be32(mp[10]);
  mb = rev8_be32(mp[11]);
  mc = rev8_be32(mp[12]);
  md = rev8_be32(mp[13]);
  me = rev8_be32(mp[14]);
  mf = rev8_be32(mp[15]);

  while (1)
  {
    STEP_SHA256_R(a, b, c, d, e, f, g, h, m0, kp[0]); /* rounds */
    STEP_SHA256_R(h, a, b, c, d, e, f, g, m1, kp[1]);
    STEP_SHA256_R(g, h, a, b, c, d, e, f, m2, kp[2]);
    STEP_SHA256_R(f, g, h, a, b, c, d, e, m3, kp[3]);
    STEP_SHA256_R(e, f, g, h, a, b, c, d, m4, kp[4]);
    STEP_SHA256_R(d, e, f, g, h, a, b, c, m5, kp[5]);
    STEP_SHA256_R(c, d, e, f, g, h, a, b, m6, kp[6]);
    STEP_SHA256_R(b, c, d, e, f, g, h, a, m7, kp[7]);
    STEP_SHA256_R(a, b, c, d, e, f, g, h, m8, kp[8]);
    STEP_SHA256_R(h, a, b, c, d, e, f, g, m9, kp[9]);
    STEP_SHA256_R(g, h, a, b, c, d, e, f, ma, kp[10]);
    STEP_SHA256_R(f, g, h, a, b, c, d, e, mb, kp[11]);
    STEP_SHA256_R(e, f, g, h, a, b, c, d, mc, kp[12]);
    STEP_SHA256_R(d, e, f, g, h, a, b, c, md, kp[13]);
    STEP_SHA256_R(c, d, e, f, g, h, a, b, me, kp[14]);
    STEP_SHA256_R(b, c, d, e, f, g, h, a, mf, kp[15]);

    if (kp == &ck[64 - 16])
    {
      break;
    }
    kp += 16;

    STEP_SHA256_K(m0, m1, m9, me); /* message schedule */
    STEP_SHA256_K(m1, m2, ma, mf);
    STEP_SHA256_K(m2, m3, mb, m0);
    STEP_SHA256_K(m3, m4, mc, m1);
    STEP_SHA256_K(m4, m5, md, m2);
    STEP_SHA256_K(m5, m6, me, m3);
    STEP_SHA256_K(m6, m7, mf, m4);
    STEP_SHA256_K(m7, m8, m0, m5);
    STEP_SHA256_K(m8, m9, m1, m6);
    STEP_SHA256_K(m9, ma, m2, m7);
    STEP_SHA256_K(ma, mb, m3, m8);
    STEP_SHA256_K(mb, mc, m4, m9);
    STEP_SHA256_K(mc, md, m5, ma);
    STEP_SHA256_K(md, me, m6, mb);
    STEP_SHA256_K(me, mf, m7, mc);
    STEP_SHA256_K(mf, m0, m8, md);
  }

  sp[0] = rev8_be32(sp[0] + a);
  sp[1] = rev8_be32(sp[1] + b);
  sp[2] = rev8_be32(sp[2] + c);
  sp[3] = rev8_be32(sp[3] + d);
  sp[4] = rev8_be32(sp[4] + e);
  sp[5] = rev8_be32(sp[5] + f);
  sp[6] = rev8_be32(sp[6] + g);
  sp[7] = rev8_be32(sp[7] + h);
}

/* initialize */

static void sha2_256_init_h0(sha2_256_t *sha, const uint8_t h0[32])

{
  memcpy(sha->s, h0, 32);
  sha->i = 0;
  sha->len = 0;
}

static void sha2_256_init(sha2_256_t *sha)
{
  /* SHA-256 initial values H0, Sect 5.3.3. */
  const uint8_t sha2_256_h0[32] = {
      0x6A, 0x09, 0xE6, 0x67, 0xBB, 0x67, 0xAE, 0x85, 0x3C, 0x6E, 0xF3,
      0x72, 0xA5, 0x4F, 0xF5, 0x3A, 0x51, 0x0E, 0x52, 0x7F, 0x9B, 0x05,
      0x68, 0x8C, 0x1F, 0x83, 0xD9, 0xAB, 0x5B, 0xE0, 0xCD, 0x19};

  sha2_256_init_h0(sha, sha2_256_h0);
}


static void sha2_256_copy(sha2_256_t *dst, const sha2_256_t *src)
{
  dst->i = src->i;
  dst->len = src->len;
  memcpy(dst->s, src->s, 32 + src->i);
}

/* SHA2-256 process input */

static void sha2_256_update(sha2_256_t *sha, const uint8_t *m, size_t m_sz)
{
  size_t l;
  uint8_t *mp = (uint8_t *)&sha->s[8];

  if (m_sz == 0)
  {
    return; /* m may be NULL */
  }

  sha->len += m_sz;
  l = 64 - sha->i;

  if (m_sz < l)
  {
    memcpy(mp + sha->i, m, m_sz);
    sha->i += m_sz;
    return;
  }
  if (sha->i > 0)
  {
    memcpy(mp + sha->i, m, l);
    sha2_256_compress(sha->s);
    m_sz -= l;
    m += l;
    sha->i = 0;
  }
  while (m_sz >= 64)
  {
    memcpy(mp, m, 64);
    sha2_256_compress(sha->s);
    m_sz -= 64;
    m += 64;
  }
  memcpy(mp, m, m_sz);
  sha->i = m_sz;
}

/* perform final padding */

static void sha2_256_final_pad(sha2_256_t *sha)
{
  uint8_t *mp = (uint8_t *)&sha->s[8];
  uint64_t x;
  size_t i;

  i = sha->i; /* last data block */
  mp[i++] = 0x80;
  if (i > 56)
  {
    memset(mp + i, 0x00, 64 - i);
    sha2_256_compress(sha->s);
    i = 0;
  }
  memset(mp + i, 0x00, 64 - i); /* clear rest */

  x = ((uint64_t)sha->len) << 3; /* process length */
  i = 64;
  while (x > 0)
  {
    mp[--i] = x & 0xFF;
    x >>= 8;
  }
}

/* produce h_sz byte hash */

static void sha2_256_final_len(sha2_256_t *sha, uint8_t *h, size_t h_sz)
{
  sha2_256_final_pad(sha);
  sha2_256_compress(sha->s);

  memcpy(h, sha->s, h_sz);
}


/* from slh_sha2.c (SLH-DSA-SHA2-128f subset) */
/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === Portable C code: Functions for instantiation of SLH-DSA with SHA2 */


/* Cat 1: Hmsg(R, PK.seed, PK.root, M) = */
/* MGF1-SHA-256(R || PK.seed || SHA-256(R ||PK.seed || PK.root || */
/* M), m) */

static void sha2_256_h_msg(slh_var_t *var, uint8_t *h, const uint8_t *r,
                           const uint8_t *m, size_t m_sz, const uint8_t *ctx,
                           size_t ctx_sz)
{
  sha2_256_t sha2;
  size_t i;
  size_t n = var->prm->n;
  uint8_t buf[16 + 16 + 32 + 4];
  size_t mgf_sz;
  uint8_t *ctr;

  /* SHA-256(R || PK.seed || PK.root || M) */
  sha2_256_init(&sha2);
  sha2_256_update(&sha2, r, n);
  sha2_256_update(&sha2, var->pk_seed, n);
  sha2_256_update(&sha2, var->pk_root, n);

  /* add "pure" domain separator and context, if supplied */
  if (ctx_sz != SLH_CTX_SZ_NO_CONTEXT)
  {
    buf[0] = 0;
    buf[1] = ctx_sz & 0xFF;
    sha2_256_update(&sha2, buf, 2);
    sha2_256_update(&sha2, ctx, ctx_sz);
  }
  /* message */
  sha2_256_update(&sha2, m, m_sz);
  sha2_256_final(&sha2, buf + 2 * n);

  /* MGF1-SHA-256(R || PK.seed || .. */
  memcpy(buf, r, n);
  memcpy(buf + n, var->pk_seed, n);

  mgf_sz = 2 * n + 32 + 4;
  ctr = buf + mgf_sz - 4;

  /* MGF1 counter mode */
  for (i = 0; i < var->prm->m; i += 32)
  {
    uint32_t c = i / 32;
    ctr[0] = c >> 24;
    ctr[1] = (c >> 16) & 0xFF;
    ctr[2] = (c >> 8) & 0xFF;
    ctr[3] = c & 0xFF;

    sha2_256_init(&sha2);
    sha2_256_update(&sha2, buf, mgf_sz);
    if ((var->prm->m - i) >= 32)
    {
      sha2_256_final(&sha2, h + i);
    }
    else
    {
      sha2_256_final(&sha2, buf);
      memcpy(h + i, buf, var->prm->m - i);
    }
  }
}


/* insert ARDSc. */

static void sha2_256_adrsc(sha2_256_t *sha2, const slh_var_t *var)
{
  uint8_t buf[22];
  adrsc_22(var, buf);
  sha2_256_update(sha2, buf, 22);
}


/* Cat 1, 3, 5: PRF(PK.seed, SK.seed, ADRS) = */
/* Trunc_n(SHA-256(PK.seed || toByte(0, 64 − n) || ADRSc || */
/* SK.seed)) */

static void sha2_256_prf(slh_var_t *var, uint8_t *h)
{
  sha2_256_t sha2;
  size_t n = var->prm->n;

  sha2_256_copy(&sha2, &var->sha2_256_pk_seed);
  sha2_256_adrsc(&sha2, var);
  sha2_256_update(&sha2, var->sk_seed, n);
  sha2_256_final_pad(&sha2);
  sha2_256_compress(sha2.s);
  memcpy(h, sha2.s, n);
  explicit_bzero(&sha2, sizeof(sha2));
}

/* Cat 1: PRFmsg(SK.prf, opt_rand, M) = */
/* Trunc_n(HMAC-SHA-256(SK.prf, opt_rand || M)) */

static void sha2_256_prf_msg(slh_var_t *var, uint8_t *h,
                             const uint8_t *opt_rand, const uint8_t *m,
                             size_t m_sz, const uint8_t *ctx, size_t ctx_sz)
{
  unsigned i;
  sha2_256_t sha2;
  uint8_t pad[64], buf[32];
  size_t n = var->prm->n;

  /* ipad */
  memcpy(pad, var->sk_prf, n);
  for (i = 0; i < n; i++)
  {
    pad[i] ^= 0x36;
  }
  memset(pad + n, 0x36, 64 - n);

  sha2_256_init(&sha2);
  sha2_256_update(&sha2, pad, 64);
  sha2_256_update(&sha2, opt_rand, n);

  /* add "pure" domain separator and context, if supplied */
  if (ctx_sz != SLH_CTX_SZ_NO_CONTEXT)
  {
    buf[0] = 0;
    buf[1] = ctx_sz & 0xFF;
    sha2_256_update(&sha2, buf, 2);
    sha2_256_update(&sha2, ctx, ctx_sz);
  }
  sha2_256_update(&sha2, m, m_sz);
  sha2_256_final(&sha2, buf);

  /* opad */
  for (i = 0; i < 64; i++)
  {
    pad[i] ^= 0x36 ^ 0x5C;
  }

  sha2_256_init(&sha2);
  sha2_256_update(&sha2, pad, 64);
  sha2_256_update(&sha2, buf, 32);
  sha2_256_final_len(&sha2, h, n);
  explicit_bzero(&sha2, sizeof(sha2));
  explicit_bzero(pad, sizeof(pad));
  explicit_bzero(buf, sizeof(buf));
}


/* Cat 1: T_l(PK.seed, ADRS, M1 ) = */
/* Trunc_n(SHA-256(PK.seed || toByte(0, 64 − n) || ADRSc || Ml )) */

static void sha2_256_tl(slh_var_t *var, uint8_t *h, const uint8_t *m,
                        size_t m_sz)
{
  sha2_256_t sha2;
  size_t n = var->prm->n;

  sha2_256_copy(&sha2, &var->sha2_256_pk_seed);
  sha2_256_adrsc(&sha2, var);
  sha2_256_update(&sha2, m, m_sz);
  sha2_256_final_len(&sha2, h, n);
}

/* Cat 1: F(PK.seed, ADRS, M1 ) = */
/* Trunc_n(SHA-256(PK.seed || toByte(0, 64 − n) || ADRSc || M1 )) */

static void sha2_256_f(slh_var_t *var, uint8_t *h, const uint8_t *m1)
{
  sha2_256_tl(var, h, m1, var->prm->n);
}

/* Cat 1: H(PK.seed, ADRS, M2 ) = */
/* Trunc_n(SHA-256(PK.seed || toByte(0, 64 − n) || ADRSc || M2 )) */

static void sha2_256_h(slh_var_t *var, uint8_t *h, const uint8_t *m1,
                       const uint8_t *m2)
{
  sha2_256_t sha2;
  size_t n = var->prm->n;

  sha2_256_copy(&sha2, &var->sha2_256_pk_seed);
  sha2_256_adrsc(&sha2, var);
  sha2_256_update(&sha2, m1, n);
  sha2_256_update(&sha2, m2, n);
  sha2_256_final_len(&sha2, h, n);
}



/* create a context */

static void sha2_mk_var(slh_var_t *var, const uint8_t *pk, const uint8_t *sk,
                        const slh_param_t *prm)
{
  uint8_t buf[128 - 24];
  size_t n = prm->n;
  var->prm = prm;

  var->prm = prm; /* store fixed parameters */
  if (sk != NULL)
  {
    memcpy(var->sk_seed, sk, n);
    memcpy(var->sk_prf, sk + n, n);
    memcpy(var->pk_seed, sk + 2 * n, n);
    memcpy(var->pk_root, sk + 3 * n, n);
  }
  else if (pk != NULL)
  {
    memcpy(var->pk_seed, pk, n);
    memcpy(var->pk_root, pk + n, n);
  }

  /* eliminate the first compression function */
  memset(buf, 0x00, sizeof(buf));
  sha2_256_init(&var->sha2_256_pk_seed);
  sha2_256_update(&var->sha2_256_pk_seed, var->pk_seed, n);
  sha2_256_update(&var->sha2_256_pk_seed, buf, 64 - n);

  /* local ADRS buffer */
  var->adrs = &var->t_adrs;
}

/* === Chaining function used in WOTS+ */
/* Algorithm 5: chain(X, i, s, PK.seed, ADRS) */

static void sha2_256_chain(slh_var_t *var, uint8_t *tmp, const uint8_t *x,
                           uint32_t i, uint32_t s)
{
  uint32_t j;
  size_t n = var->prm->n;
  sha2_256_t sha2;
  uint32_t sp[8 + 24];
  uint8_t *mp = (uint8_t *)&sp[8];
  uint8_t *op = (uint8_t *)&sha2.s[8];

  /* these cases exist */
  if (s == 0)
  {
    memmove(tmp, x, n);
    return;
  }

  /* set initial address */
  adrs_set_hash_address(var, i);

  /* initial set-up */
  sha2_256_copy(&sha2, &var->sha2_256_pk_seed);
  sha2_256_adrsc(&sha2, var);
  sha2_256_update(&sha2, x, n);
  if (s == 1)
  {
    /* just one hash */
    sha2_256_final_len(&sha2, tmp, n);
    return;
  }
  sha2_256_final_pad(&sha2);
  memcpy(sp, sha2.s, sizeof(sp));
  sha2_256_compress(sp);

  /* iteration */
  for (j = 1; j < s; j++)
  {
    memcpy(mp + 22, sp, n);        /* copy result back to input */
    slh_tobyte(mp + 18, i + j, 4); /* hash address, last part of ADSc */
    memcpy(sp, sha2.s, 32 + 18);   /* PK.seed compressed, start of ADRSc */
    memcpy(mp + 22 + n, op + 22 + n, 64 - 22 - n); /* padding */
    sha2_256_compress(sp);
  }

  /* final output */
  memcpy(tmp, sp, n);
}

/* Combination WOTS PRF + Chain */

static void sha2_256_wots_chain(slh_var_t *var, uint8_t *tmp, uint32_t s)
{
  /* PRF secret key */
  adrs_set_type(var, ADRS_WOTS_PRF);
  adrs_set_tree_index(var, 0);
  sha2_256_prf(var, tmp);

  /* chain */
  adrs_set_type(var, ADRS_WOTS_HASH);
  adrs_set_tree_index(var, 0);
  sha2_256_chain(var, tmp, tmp, 0, s);
}

/* Combination FORS PRF + F (if s == 1) */

static void sha2_256_fors_hash(slh_var_t *var, uint8_t *tmp, uint32_t s)
{
  /* PRF secret key */
  adrs_set_type(var, ADRS_FORS_PRF);
  adrs_set_tree_height(var, 0);
  sha2_256_prf(var, tmp);

  /* hash it again */
  if (s == 1)
  {
    adrs_set_type(var, ADRS_FORS_TREE);
    sha2_256_f(var, tmp, tmp);
  }
}

/* 10.2.   SLH-DSA Using SHA2 for Security Category 1 */


static const slh_param_t slh_dsa_sha2_128f = {/* .alg_id = */ "SLH-DSA-SHA2-128f",
                                       /* .n = */ 16,
                                       /* .h = */ 66,
                                       /* .d = */ 22,
                                       /* .hp = */ 3,
                                       /* .a = */ 6,
                                       /* .k = */ 33,
                                       /* .lg_w = */ 4,
                                       /* .m = */ 34,
                                       /* .mk_var = */ sha2_mk_var,
                                       /* .chain = */ sha2_256_chain,
                                       /* .wots_chain = */ sha2_256_wots_chain,
                                       /* .fors_hash = */ sha2_256_fors_hash,
                                       /* .h_msg = */ sha2_256_h_msg,
                                       /* .prf = */ sha2_256_prf,
                                       /* .prf_msg = */ sha2_256_prf_msg,
                                       /* .h_f = */ sha2_256_f,
                                       /* .h_h = */ sha2_256_h,
                                       /* .h_t = */ sha2_256_tl};


/* from slh_dsa.c (SLH-DSA pure subset) */
/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === FIPS 205 Stateless Hash-Based Digital Signature Standard */


/* === Internal */

/* helper functions to compute "len = len1 + len2" */

static SLH_INLINE uint32_t get_len1(const slh_param_t *prm)
{
  return ((8 * prm->n + (prm->lg_w - 1)) / prm->lg_w);
}

/* === Computes len2 (Equation 5.3). */
/* Algorithm 1: gen_len2(n, lg_w) */

static SLH_INLINE uint32_t gen_len2(const slh_param_t *prm)
{
  uint32_t len2, cap, maxs;

  /* "When lg_w = 4 and 9 <= n <= 136, the value of len2 will be 3." */
  if (prm->lg_w == 4 && prm->n >= 9 && prm->n <= 136)
  {
    return 3;
  }

  maxs = get_len1(prm) * ((1 << prm->lg_w) - 1);
  len2 = 1;
  cap = 1 << prm->lg_w;
  while (cap < maxs)
  {
    len2++;
    cap <<= prm->lg_w;
  }
  return len2;
}

static SLH_INLINE uint32_t get_len(const slh_param_t *prm)
{
  return get_len1(prm) + gen_len2(prm);
}

/* Return signature size in bytes for parameter set *prm. */
static size_t slh_sig_sz(const slh_param_t *prm)
{
  return (1 + prm->k * (1 + prm->a) + prm->h + prm->d * get_len(prm)) * prm->n;
}

/* === Compute the base 2**b representation of X. */
/* Algorithm 4: base_2b(X, b, out_len) */

static SLH_INLINE size_t base_2b(uint32_t *v, const uint8_t *x, uint32_t b,
                             size_t v_len)
{
  size_t i, j;
  uint32_t l, t, m;

  j = 0;
  l = 0;
  t = 0;
  m = (1 << b) - 1;
  for (i = 0; i < v_len; i++)
  {
    while (l < b)
    {
      t = (t << 8) + ((uint32_t) x[j++]);
      l += 8;
    }
    l -= b;
    v[i] = (t >> l) & m;
  }
  return j;
}

/* === Chaining function used in WOTS+ */
/* Algorithm 5: chain(X, i, s, PK.seed, ADRS) */
/* (see prm->chain) */

/* === Generate a WOTS+ public key. */
/* Algorithm 6: wots_PKgen(SK.seed, PK.seed, ADRS) */
/* (see xmms_node) */

/* === Generate a WOTS+ signature on an n-byte message. */
/* Algorithm 7: wots_sign(M, SK.seed, PK.seed, ADRS) */

/* (wots_csum is a shared helper function for algorithms 7 and 8) */
static void wots_csum(uint32_t *vm, const uint8_t *m, const slh_param_t *prm)
{
  uint32_t csum, i, t;
  uint32_t len1, len2;
  uint8_t buf[4];

  len1 = get_len1(prm);
  len2 = gen_len2(prm);

  base_2b(vm, m, prm->lg_w, len1);

  csum = 0;
  t = (1 << prm->lg_w) - 1;
  for (i = 0; i < len1; i++)
  {
    csum += t - vm[i];
  }
  csum <<= (8 - ((len2 * prm->lg_w) & 7)) & 7;

  t = (len2 * prm->lg_w + 7) / 8;
  memset(buf, 0, sizeof(buf));
  slh_tobyte(buf, csum, t);

  base_2b(&vm[len1], buf, prm->lg_w, len2);
}

static size_t wots_sign(slh_var_t *var, uint8_t *sig, const uint8_t *m)
{
  const slh_param_t *prm = var->prm;
  uint32_t i, len;
  uint32_t vm[SLH_MAX_LEN];
  size_t n = prm->n;

  len = get_len(prm);
  wots_csum(vm, m, prm);

  for (i = 0; i < len; i++)
  {
    adrs_set_chain_address(var, i);
    prm->wots_chain(var, sig, vm[i]);
    sig += n;
  }
  return n * len;
}

/* === Compute a WOTS+ public key from a message and its signature. */
/* Algorithm 8: wots_PKFromSig(sig, M, PK.seed, ADRS) */

static void wots_pk_from_sig(slh_var_t *var, uint8_t *pk, const uint8_t *sig,
                             const uint8_t *m)
{
  const slh_param_t *prm = var->prm;
  size_t n = prm->n;
  uint32_t i, t, len;
  uint32_t vm[SLH_MAX_LEN];
  uint8_t tmp[SLH_MAX_LEN * SLH_MAX_N];
  size_t tmp_sz;

  wots_csum(vm, m, prm);

  len = get_len(prm);
  t = (1 << prm->lg_w) - 1;
  tmp_sz = 0;
  for (i = 0; i < len; i++)
  {
    adrs_set_chain_address(var, i);
    prm->chain(var, tmp + tmp_sz, sig + tmp_sz, vm[i], t - vm[i]);
    tmp_sz += n;
  }

  adrs_set_type_and_clear_not_kp(var, ADRS_WOTS_PK);
  prm->h_t(var, pk, tmp, tmp_sz);
}

/* === Compute the root of a Merkle subtree of WOTS+ public keys. */
/* Algorithm 9: xmss_node(SK.seed, i, z, PK.seed, ADRS) */

static void xmss_node(slh_var_t *var, uint8_t *node, uint32_t i, uint32_t z)
{
  const slh_param_t *prm = var->prm;
  uint32_t j, k, w1;
  int p;
  uint8_t *h0, h[SLH_MAX_HP][SLH_MAX_N];
  uint8_t tmp[SLH_MAX_LEN * SLH_MAX_N];
  uint8_t *sk;
  size_t n = prm->n;
  size_t len = get_len(prm);

  p = -1;
  i <<= z;
  w1 = (1 << prm->lg_w) - 1;
  for (j = 0; j < (1u << z); j++)
  {
    adrs_set_key_pair_address(var, i);

    /* === Generate a WOTS+ public key. */
    /* Algorithm 6: wots_PKgen(SK.seed, PK.seed, ADRS) */
    sk = tmp;
    for (k = 0; k < len; k++)
    {
      adrs_set_chain_address(var, k);
      prm->wots_chain(var, sk, w1);
      sk += n;
    }
    adrs_set_type_and_clear_not_kp(var, ADRS_WOTS_PK);
    h0 = p >= 0 ? h[p] : node;
    p++;
    prm->h_t(var, h0, tmp, len * n);

    /* this xmss_node() implementation is non-recursive */
    for (k = 0; (j >> k) & 1; k++)
    {
      adrs_set_type_and_clear(var, ADRS_TREE);
      adrs_set_tree_height(var, k + 1);
      adrs_set_tree_index(var, i >> (k + 1));
      p--;
      h0 = p >= 1 ? h[p - 1] : node;
      prm->h_h(var, h0, h0, h[p]);
    }
    i++; /* advance index */
  }
}

/* === Generate an XMSS signature. */
/* Algorithm 10: xmss_sign(M, SK.seed, idx, PK.seed, ADRS) */

static size_t xmss_sign(slh_var_t *var, uint8_t *sx, const uint8_t *m,
                        uint32_t idx)
{
  const slh_param_t *prm = var->prm;
  uint32_t j, k;
  uint8_t *auth;
  size_t sx_sz = 0;
  size_t n = prm->n;

  sx_sz = get_len(prm) * n;
  auth = sx + sx_sz;

  for (j = 0; j < prm->hp; j++)
  {
    k = (idx >> j) ^ 1;
    xmss_node(var, auth, k, j);
    auth += n;
  }
  sx_sz += prm->hp * n;

  adrs_set_type_and_clear_not_kp(var, ADRS_WOTS_HASH);
  adrs_set_key_pair_address(var, idx);
  wots_sign(var, sx, m);

  return sx_sz;
}

/* === Compute an XMSS public key from an XMSS signature. */
/* Algorithm 11: xmss_PKFromSig(idx, SIGXMSS, M, PK.seed, ADRS) */

static void xmss_pk_from_sig(slh_var_t *var, uint8_t *root, uint32_t idx,
                             const uint8_t *sig, const uint8_t *m)
{
  const slh_param_t *prm = var->prm;
  size_t n = prm->n;
  uint32_t k;
  const uint8_t *auth;

  adrs_set_type_and_clear_not_kp(var, ADRS_WOTS_HASH);
  adrs_set_key_pair_address(var, idx);

  wots_pk_from_sig(var, root, sig, m);
  adrs_set_type_and_clear(var, ADRS_TREE);

  auth = sig + (get_len(prm) * n);

  for (k = 0; k < prm->hp; k++)
  {
    adrs_set_tree_height(var, k + 1);
    adrs_set_tree_index(var, idx >> (k + 1));

    if (((idx >> k) & 1) == 0)
    {
      prm->h_h(var, root, root, auth);
    }
    else
    {
      prm->h_h(var, root, auth, root);
    }
    auth += n;
  }
}

/* === Generate a hypertree signature. */
/* Algorithm 12: ht_sign(M, SK.seed, PK.seed, idx_tree, idx_leaf ) */

static size_t ht_sign(slh_var_t *var, uint8_t *sh, uint8_t *m, uint64_t i_tree,
                      uint32_t i_leaf)
{
  const slh_param_t *prm = var->prm;
  uint32_t j;
  size_t sx_sz;

  adrs_zero(var);
  adrs_set_tree_address(var, i_tree);
  sx_sz = xmss_sign(var, sh, m, i_leaf);

  for (j = 1; j < prm->d; j++)
  {
    xmss_pk_from_sig(var, m, i_leaf, sh, m);

    /*
     * Declassify the XMSS root of layer j-1.
     * Required to use it in conditional-branches in WOTS+ signing of the
     * next layer.
     * This is needed because it is computed from SK.seed, which is marked as
     * secret (=undefined).
     */
    SLH_CT_TESTING_DECLASSIFY(m, prm->n);

    sh += sx_sz;

    i_leaf = i_tree & ((1 << prm->hp) - 1);
    i_tree >>= prm->hp;
    adrs_set_layer_address(var, j);
    adrs_set_tree_address(var, i_tree);
    xmss_sign(var, sh, m, i_leaf);
  }

  return sx_sz * prm->d;
}

/* === Verify a hypertree signature. */
/* Algorithm 13: ht_verify(M, SIG_HT, PK.seed, idx_tree, idx_leaf, PK.root) */

static int ht_verify(slh_var_t *var, const uint8_t *m, const uint8_t *sig_ht,
                     uint64_t i_tree, uint32_t i_leaf)
{
  const slh_param_t *prm = var->prm;
  uint32_t j;
  uint8_t node[SLH_MAX_N] = {0};
  size_t st_sz;

  adrs_zero(var);
  adrs_set_tree_address(var, i_tree);

  xmss_pk_from_sig(var, node, i_leaf, sig_ht, m);

  st_sz = (prm->hp + get_len(prm)) * prm->n;

  for (j = 1; j < prm->d; j++)
  {
    i_leaf = i_tree & ((1 << prm->hp) - 1);
    i_tree >>= prm->hp;
    adrs_set_layer_address(var, j);
    adrs_set_tree_address(var, i_tree);
    sig_ht += st_sz;
    xmss_pk_from_sig(var, node, i_leaf, sig_ht, node);
  }

  return memcmp(node, var->pk_root, prm->n) == 0;
}

/* === Generate a FORS private-key value. */
/* Algorithm 14: fors_SKgen(SK.seed, PK.seed, ADRS, idx) */

/* ( see prm->fors_hash() ) */

/* === Computes the root of a Merkle subtree of FORS public values. */
/* Algorithm 15: fors_node(SK.seed, i, z, PK.seed, ADRS) */

static void fors_node(slh_var_t *var, uint8_t *node, uint32_t i, uint32_t z)
{
  const slh_param_t *prm = var->prm;
  uint8_t h[SLH_MAX_A][SLH_MAX_N], *h0;
  uint32_t j, k;
  int p;

  p = -1;
  i <<= z;
  for (j = 0; j < (1u << z); j++)
  {
    /* fors_SKgen() + hash */
    adrs_set_tree_index(var, i);
    h0 = p >= 0 ? h[p] : node;
    p++;
    prm->fors_hash(var, h0, 1);

    /* this fors_node() implementation is non-recursive */
    for (k = 0; (j >> k) & 1; k++)
    {
      adrs_set_tree_height(var, k + 1);
      adrs_set_tree_index(var, i >> (k + 1));
      p--;
      h0 = p > 0 ? h[p - 1] : node;
      prm->h_h(var, h0, h0, h[p]);
    }
    i++; /* advance index */
  }
}

/* === Generates a FORS signature. */
/* Algorithm 16: fors_sign(md, SK.seed, PK.seed, ADRS) */

static size_t fors_sign(slh_var_t *var, uint8_t *sf, const uint8_t *md)
{
  const slh_param_t *prm = var->prm;
  uint32_t i, j, s;
  uint32_t vi[SLH_MAX_K];
  size_t n = prm->n;

  base_2b(vi, md, prm->a, prm->k);

  for (i = 0; i < prm->k; i++)
  {
    /* fors_SKgen() */
    adrs_set_tree_index(var, (i << prm->a) + vi[i]);
    prm->fors_hash(var, sf, 0);
    sf += n;

    for (j = 0; j < prm->a; j++)
    {
      s = (vi[i] >> j) ^ 1;
      fors_node(var, sf, (i << (prm->a - j)) + s, j);
      sf += n;
    }
  }
  return n * prm->k * (1 + prm->a);
}

/* === Compute a FORS public key from a FORS signature. */
/* Algorithm 17: fors_pkFromSig(SIGFORS , md, PK.seed, ADRS) */

static void fors_pk_from_sig(slh_var_t *var, uint8_t *pk, const uint8_t *sf,
                             const uint8_t *md)
{
  const slh_param_t *prm = var->prm;
  uint32_t i, j, idx;
  uint32_t vi[SLH_MAX_K];
  uint8_t root[SLH_MAX_K * SLH_MAX_N];
  uint8_t *node;
  size_t n = prm->n;

  base_2b(vi, md, prm->a, prm->k);

  node = root;
  for (i = 0; i < prm->k; i++)
  {
    adrs_set_tree_height(var, 0);

    idx = (i << prm->a) + vi[i];
    adrs_set_tree_index(var, idx);

    prm->h_f(var, node, sf);
    sf += n;

    for (j = 0; j < prm->a; j++)
    {
      adrs_set_tree_height(var, j + 1);
      adrs_set_tree_index(var, idx >> (j + 1));

      if (((vi[i] >> j) & 1) == 0)
      {
        prm->h_h(var, node, node, sf);
      }
      else
      {
        prm->h_h(var, node, sf, node);
      }
      sf += n;
    }
    node += n;
  }

  adrs_set_type_and_clear_not_kp(var, ADRS_FORS_ROOTS);
  prm->h_t(var, pk, root, prm->k * n);
}

/* === Public API */




/* === Generates an SLH-DSA key pair. */
/* Algorithm 18: slh_keygen_internal(SK.seed, SK.prf, PK.seed) */

static int slh_keygen_internal(uint8_t *sk, uint8_t *pk, const uint8_t *sk_seed,
                        const uint8_t *sk_prf, const uint8_t *pk_seed,
                        const slh_param_t *prm)
{
  slh_var_t var;
  size_t n = prm->n;

  memcpy(sk, sk_seed, n);           /* SK_seed */
  memcpy(sk + n, sk_prf, n);        /* SK.prf */
  memcpy(sk + 2 * n, pk_seed, n);   /* PK.seed */
  memset(sk + 3 * n, 0x00, n);      /* PK.root not generated yet */
  prm->mk_var(&var, NULL, sk, prm); /* fill in partial */

  adrs_zero(&var);
  adrs_set_layer_address(&var, prm->d - 1);
  memcpy(pk, pk_seed, n);              /* PK.seed in pk */
  xmss_node(&var, pk + n, 0, prm->hp); /* PK.root in pk (compute) */

  /* Declassify public key */
  SLH_CT_TESTING_DECLASSIFY(pk, 2 * n);

  memcpy(sk + 3 * n, pk + n, n); /* PK.root in sk */

  explicit_bzero(&var, sizeof(var));
  return 0;
}


/* === sigGen === */

/* (Shared helper function for algorithms 18 and 19.) */

static void split_digest(uint64_t *i_tree, uint32_t *i_leaf,
                         const uint8_t *digest, const slh_param_t *prm)
{
  size_t md_sz = (prm->k * prm->a + 7) / 8;
  const uint8_t *pi_tree = digest + md_sz;
  size_t i_tree_sz = (prm->h - prm->hp + 7) / 8;
  size_t i_leaf_sz = (prm->hp + 7) / 8;
  const uint8_t *pi_leaf = pi_tree + i_tree_sz;

  *i_tree = slh_toint(pi_tree, i_tree_sz);
  *i_leaf = slh_toint(pi_leaf, i_leaf_sz);
  if ((prm->h - prm->hp) != 64)
  {
    *i_tree &= (UINT64_C(1) << (prm->h - prm->hp)) - UINT64_C(1);
  }
  *i_leaf &= (1 << prm->hp) - 1;
}

/* Core signing function that just takes in "digest" and an already */
/* initialized secret key context. *sig points to signature after */
/* randomizer.  Returns the length of |SIG_FORS + SIG_HT| written at *sig. */

static size_t slh_sign_digest(slh_var_t *var, uint8_t *sig,
                              const uint8_t *digest)
{
  const uint8_t *md = digest;
  uint64_t i_tree = 0;
  uint32_t i_leaf = 0;
  uint8_t pk_fors[SLH_MAX_N] = {0};
  size_t sig_sz;

  split_digest(&i_tree, &i_leaf, digest, var->prm);

  adrs_zero(var);
  adrs_set_tree_address(var, i_tree);
  adrs_set_type_and_clear_not_kp(var, ADRS_FORS_TREE);
  adrs_set_key_pair_address(var, i_leaf);

  /* SIG_FORS */
  sig_sz = fors_sign(var, sig, md);
  fors_pk_from_sig(var, pk_fors, sig, md);

  /*
   * Declassify the FORS public key.
   * Required to use it in conditional-branches in WOTS+ signing.
   * This is needed because it is computed from SK.seed, which is marked as
   * secret (=undefined).
   */
  SLH_CT_TESTING_DECLASSIFY(pk_fors, var->prm->n);

  /* SIG_HT */
  sig += sig_sz;
  sig_sz += ht_sign(var, sig, pk_fors, i_tree, i_leaf);

  return sig_sz;
}


/* Algorithm 22: slh_sign(M, ctx, SK) */

static size_t slh_sign(uint8_t *sig, const uint8_t *m, size_t m_sz, const uint8_t *ctx,
                size_t ctx_sz, const uint8_t *sk, const uint8_t *addrnd,
                const slh_param_t *prm)
{
  slh_var_t var;
  const uint8_t *opt_rand;
  uint8_t digest[SLH_MAX_M] = {0};
  size_t sig_sz;

  if (ctx_sz > 255)
  {
    return 0;
  }

  /* set up secret key etc */
  prm->mk_var(&var, NULL, sk, prm);

  if (addrnd != NULL)
  {
    opt_rand = addrnd; /* randomnesss; non-determinsitic */
  }
  else
  {
    opt_rand = var.pk_seed; /* deterministic variant */
  }

  /* randomized hashing; R (first part of signarure) */
  sig_sz = prm->n;
  prm->prf_msg(&var, sig, opt_rand, m, m_sz, ctx, ctx_sz);

  /*
   * Declassify the randomizer R.
   * Required to use the message digest derived from it in conditional-branches
   * and as tree indices.
   * This is needed because R is computed from SK.prf, which is marked as
   * secret (=undefined).
   */
  SLH_CT_TESTING_DECLASSIFY(sig, prm->n);

  prm->h_msg(&var, digest, sig, m, m_sz, ctx, ctx_sz);

  /* create FORS and HT signature parts */
  sig_sz += slh_sign_digest(&var, sig + sig_sz, digest);

  explicit_bzero(&var, sizeof(var));
  explicit_bzero(digest, sizeof(digest));
  return sig_sz;
}

/* === sigVer === */

/* most of Algorithm 20: slh_verify_internal(M, SIG, PK) */

static int slh_verify_digest(slh_var_t *var, const uint8_t *digest,
                             const uint8_t *sig, size_t sig_sz,
                             const slh_param_t *prm)
{
  uint8_t pk_fors[SLH_MAX_N] = { 0 };
  const uint8_t *sig_fors;
  const uint8_t *sig_ht;
  const uint8_t *md = digest;
  uint64_t i_tree = 0;
  uint32_t i_leaf = 0;

  sig_fors = sig + prm->n;
  sig_ht = sig + ((1 + prm->k * (1 + prm->a)) * prm->n);

  /* check signature length */
  if (sig_sz != slh_sig_sz(prm))
  {
    return 0; /* false */
  }

  split_digest(&i_tree, &i_leaf, digest, prm);

  adrs_zero(var);
  adrs_set_tree_address(var, i_tree);
  adrs_set_type_and_clear_not_kp(var, ADRS_FORS_TREE);
  adrs_set_key_pair_address(var, i_leaf);

  fors_pk_from_sig(var, pk_fors, sig_fors, md);

  return ht_verify(var, pk_fors, sig_ht, i_tree, i_leaf);
}


/* === Verifies a pure SLH-DSA signature. */
/* Algorithm 24: slh_verify(M, SIG, ctx, PK) */

static int slh_verify(const uint8_t *m, size_t m_sz, const uint8_t *sig, size_t sig_sz,
               const uint8_t *ctx, size_t ctx_sz, const uint8_t *pk,
               const slh_param_t *prm)
{
  slh_var_t var;
  uint8_t digest[SLH_MAX_M];

  if (ctx_sz > 255)
  {
    return 0; /* false */
  }

  if (sig_sz != slh_sig_sz(prm))
  {
    return 0; /* false */
  }

  /* create the "pure" hash (with context) */
  prm->mk_var(&var, pk, NULL, prm);
  prm->h_msg(&var, digest, sig, m, m_sz, ctx, ctx_sz);

  return slh_verify_digest(&var, digest, sig, sig_sz, prm);
}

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
