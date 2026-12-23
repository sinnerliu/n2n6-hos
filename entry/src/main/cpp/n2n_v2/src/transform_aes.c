/*
 * OpenSSL-free AES-CBC transform for cnn2n v2.8.2 using n2n6 pure C + ARM64 CE backend.
 * Wire-format compatible with cnn2n v2.8.2 transform_aes.c (version=1, 8-byte IV seed).
 */

#include "n2n.h"

#ifdef N2N_HAVE_AES

#include <string.h>
#include "aes.h"
#include "sha.h"

#define N2N_AES_TRANSFORM_VERSION     1
#define TRANSOP_AES_VER_SIZE          1
#define TRANSOP_AES_IV_SEED_SIZE      8
#define TRANSOP_AES_IV_PADDING_SIZE   (N2N_AES_BLOCK_SIZE - TRANSOP_AES_IV_SEED_SIZE)
#define TRANSOP_AES_IV_KEY_BYTES      N2N_AES128_KEY_BYTES
#define TRANSOP_AES_PREAMBLE_SIZE     (TRANSOP_AES_VER_SIZE + TRANSOP_AES_IV_SEED_SIZE)

typedef struct transop_aes {
  n2n_aes_context_t *cbc_ctx;
  n2n_aes_context_t *iv_ctx;
  uint8_t            iv_pad_val[TRANSOP_AES_IV_PADDING_SIZE];
} transop_aes_t;

static int transop_deinit_aes(n2n_trans_op_t *arg) {
  transop_aes_t *priv = (transop_aes_t *)arg->priv;
  if (priv) {
    if (priv->cbc_ctx) n2n_aes_deinit(priv->cbc_ctx);
    if (priv->iv_ctx) n2n_aes_deinit(priv->iv_ctx);
    free(priv);
    arg->priv = NULL;
  }
  return 0;
}

static void set_aes_cbc_iv(transop_aes_t *priv, uint8_t *ivec, const uint8_t *iv_seed) {
  uint8_t iv_full[N2N_AES_BLOCK_SIZE];
  memcpy(iv_full, priv->iv_pad_val, TRANSOP_AES_IV_PADDING_SIZE);
  memcpy(iv_full + TRANSOP_AES_IV_PADDING_SIZE, iv_seed, TRANSOP_AES_IV_SEED_SIZE);
  n2n_aes_ecb_encrypt(ivec, iv_full, priv->iv_ctx);
}

static int transop_encode_aes(n2n_trans_op_t *arg,
                              uint8_t *outbuf,
                              size_t out_len,
                              const uint8_t *inbuf,
                              size_t in_len,
                              const n2n_mac_t peer_mac) {
  int len2 = -1;
  transop_aes_t *priv = (transop_aes_t *)arg->priv;
  (void)peer_mac;

  if (in_len <= N2N_PKT_BUF_SIZE && (in_len + TRANSOP_AES_PREAMBLE_SIZE) <= out_len) {
    size_t idx = 0;
    uint8_t iv_seed[TRANSOP_AES_IV_SEED_SIZE];
    uint8_t enc_ivec[N2N_AES_BLOCK_SIZE];
    uint8_t assembly[N2N_PKT_BUF_SIZE];
    uint8_t padding = 0;
    size_t len = in_len;

    encode_uint8(outbuf, &idx, N2N_AES_TRANSFORM_VERSION);
    uint64_t r = n2n_rand();
    memcpy(iv_seed, &r, TRANSOP_AES_IV_SEED_SIZE);
    encode_buf(outbuf, &idx, iv_seed, TRANSOP_AES_IV_SEED_SIZE);

    memcpy(assembly, inbuf, in_len);
    len2 = (int)(((len / N2N_AES_BLOCK_SIZE) + 1) * N2N_AES_BLOCK_SIZE);
    padding = (uint8_t)(len2 - len);
    if (len2 > N2N_PKT_BUF_SIZE) {
      return -1;
    }
    assembly[len2 - 1] = padding;

    if ((size_t)len2 + TRANSOP_AES_PREAMBLE_SIZE > out_len) {
      return -1;
    }

    set_aes_cbc_iv(priv, enc_ivec, iv_seed);
    n2n_aes_cbc_encrypt(outbuf + TRANSOP_AES_PREAMBLE_SIZE, assembly, (size_t)len2, enc_ivec, priv->cbc_ctx);
    len2 += TRANSOP_AES_PREAMBLE_SIZE;
    arg->tx_cnt++;
  }

  return len2;
}

static int transop_decode_aes(n2n_trans_op_t *arg,
                              uint8_t *outbuf,
                              size_t out_len,
                              const uint8_t *inbuf,
                              size_t in_len,
                              const n2n_mac_t sender_mac) {
  int len = 0;
  transop_aes_t *priv = (transop_aes_t *)arg->priv;
  (void)sender_mac;

  if ((in_len >= TRANSOP_AES_PREAMBLE_SIZE) &&
      (((in_len - TRANSOP_AES_PREAMBLE_SIZE) % N2N_AES_BLOCK_SIZE) == 0)) {
    size_t rem = in_len;
    size_t idx = 0;
    uint8_t aes_enc_ver = 0;
    uint8_t iv_seed[TRANSOP_AES_IV_SEED_SIZE];
    uint8_t dec_ivec[N2N_AES_BLOCK_SIZE];
    uint8_t assembly[N2N_PKT_BUF_SIZE];

    decode_uint8(&aes_enc_ver, inbuf, &rem, &idx);
    if (aes_enc_ver == N2N_AES_TRANSFORM_VERSION) {
      decode_buf(iv_seed, TRANSOP_AES_IV_SEED_SIZE, inbuf, &rem, &idx);
      len = (int)(in_len - TRANSOP_AES_PREAMBLE_SIZE);
      if (len <= 0 || len > N2N_PKT_BUF_SIZE) {
        return 0;
      }

      set_aes_cbc_iv(priv, dec_ivec, iv_seed);
      n2n_aes_cbc_decrypt(assembly, inbuf + TRANSOP_AES_PREAMBLE_SIZE, (size_t)len, dec_ivec, priv->cbc_ctx);

      uint8_t padding = assembly[len - 1];
      if (padding > 0 && padding <= N2N_AES_BLOCK_SIZE && padding <= (uint8_t)len) {
        len -= padding;
        if ((size_t)len <= out_len) {
          memcpy(outbuf, assembly, (size_t)len);
          arg->rx_cnt++;
        } else {
          len = 0;
        }
      } else {
        len = 0;
      }
    } else {
      traceEvent(TRACE_ERROR, "decode_aes unsupported AES version %u.", aes_enc_ver);
    }
  } else {
    traceEvent(TRACE_ERROR, "decode_aes inbuf wrong size (%u) to decrypt.", (unsigned)in_len);
  }

  return len;
}

static int setup_aes_key(transop_aes_t *priv, const uint8_t *key, ssize_t key_size) {
  size_t aes_key_size_bytes;
  uint8_t key_mat_buf[N2N_SHA512_DIGEST_LENGTH + N2N_SHA256_DIGEST_LENGTH];
  size_t key_mat_buf_length;

  if (key_size >= 65) {
    aes_key_size_bytes = N2N_AES256_KEY_BYTES;
    n2n_sha512(key, (size_t)key_size, key_mat_buf);
    key_mat_buf_length = N2N_SHA512_DIGEST_LENGTH;
  } else if (key_size >= 44) {
    aes_key_size_bytes = N2N_AES192_KEY_BYTES;
    n2n_sha384(key, (size_t)key_size, key_mat_buf);
    n2n_sha256(key_mat_buf, N2N_SHA384_DIGEST_LENGTH, key_mat_buf + N2N_SHA384_DIGEST_LENGTH);
    key_mat_buf_length = N2N_SHA384_DIGEST_LENGTH + N2N_SHA256_DIGEST_LENGTH;
  } else {
    aes_key_size_bytes = N2N_AES128_KEY_BYTES;
    n2n_sha256(key, (size_t)key_size, key_mat_buf);
    n2n_sha256(key_mat_buf, N2N_SHA256_DIGEST_LENGTH, key_mat_buf + N2N_SHA256_DIGEST_LENGTH);
    key_mat_buf_length = 2 * N2N_SHA256_DIGEST_LENGTH;
  }

  if (key_mat_buf_length < (aes_key_size_bytes + TRANSOP_AES_IV_KEY_BYTES + TRANSOP_AES_IV_PADDING_SIZE)) {
    return 1;
  }

  if (n2n_aes_init(key_mat_buf, aes_key_size_bytes, &priv->cbc_ctx) != 0) {
    return -1;
  }
  if (n2n_aes_init(key_mat_buf + aes_key_size_bytes, TRANSOP_AES_IV_KEY_BYTES, &priv->iv_ctx) != 0) {
    return -1;
  }
  memcpy(priv->iv_pad_val, key_mat_buf + aes_key_size_bytes + TRANSOP_AES_IV_KEY_BYTES, TRANSOP_AES_IV_PADDING_SIZE);

  traceEvent(TRACE_DEBUG, "AES %u bits setup completed (pure C / HW accel)", (unsigned)(aes_key_size_bytes * 8));
  return 0;
}

static void transop_tick_aes(n2n_trans_op_t *arg, time_t now) { (void)arg; (void)now; }

int n2n_transop_aes_cbc_init(const n2n_edge_conf_t *conf, n2n_trans_op_t *ttt) {
  transop_aes_t *priv;
  const u_char *encrypt_key = (const u_char *)conf->encrypt_key;
  size_t encrypt_key_len = strlen(conf->encrypt_key);

  memset(ttt, 0, sizeof(*ttt));
  ttt->transform_id = N2N_TRANSFORM_ID_AESCBC;
  ttt->tick = transop_tick_aes;
  ttt->deinit = transop_deinit_aes;
  ttt->fwd = transop_encode_aes;
  ttt->rev = transop_decode_aes;

  priv = (transop_aes_t *)calloc(1, sizeof(transop_aes_t));
  if (!priv) {
    traceEvent(TRACE_ERROR, "cannot allocate transop_aes_t memory");
    return -1;
  }
  ttt->priv = priv;

  return setup_aes_key(priv, encrypt_key, (ssize_t)encrypt_key_len);
}

#endif /* N2N_HAVE_AES */
