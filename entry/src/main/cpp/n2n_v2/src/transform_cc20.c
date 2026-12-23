/*
 * OpenSSL-free ChaCha20 transform for cnn2n v2.8.2 using n2n6 pure C backend.
 * Wire-format compatible with cnn2n v2.8.2 transform_cc20.c (version=1, 16-byte IV).
 */

#include "n2n.h"

#ifdef N2N_HAVE_CC20

#include <string.h>
#include "cc20.h"
#include "sha.h"

#define N2N_CC20_TRANSFORM_VERSION    1
#define TRANSOP_CC20_VER_SIZE         1
#define TRANSOP_CC20_PREAMBLE_SIZE    (TRANSOP_CC20_VER_SIZE + CC20_IV_SIZE)

typedef struct transop_cc20 {
  cc20_context_t *ctx;
} transop_cc20_t;

static int transop_deinit_cc20(n2n_trans_op_t *arg) {
  transop_cc20_t *priv = (transop_cc20_t *)arg->priv;
  if (priv) {
    if (priv->ctx) cc20_deinit(priv->ctx);
    free(priv);
    arg->priv = NULL;
  }
  return 0;
}

static int transop_encode_cc20(n2n_trans_op_t *arg,
                               uint8_t *outbuf,
                               size_t out_len,
                               const uint8_t *inbuf,
                               size_t in_len,
                               const n2n_mac_t peer_mac) {
  int len = -1;
  transop_cc20_t *priv = (transop_cc20_t *)arg->priv;
  (void)peer_mac;

  if (in_len <= N2N_PKT_BUF_SIZE && (in_len + TRANSOP_CC20_PREAMBLE_SIZE) <= out_len) {
    size_t idx = 0;
    uint8_t iv[CC20_IV_SIZE];

    encode_uint8(outbuf, &idx, N2N_CC20_TRANSFORM_VERSION);
    uint64_t r1 = n2n_rand();
    uint64_t r2 = n2n_rand();
    memcpy(iv, &r1, 8);
    memcpy(iv + 8, &r2, 8);
    encode_buf(outbuf, &idx, iv, CC20_IV_SIZE);

    cc20_crypt(outbuf + TRANSOP_CC20_PREAMBLE_SIZE, inbuf, in_len, iv, priv->ctx);
    len = (int)(in_len + TRANSOP_CC20_PREAMBLE_SIZE);
    arg->tx_cnt++;
  }

  return len;
}

static int transop_decode_cc20(n2n_trans_op_t *arg,
                               uint8_t *outbuf,
                               size_t out_len,
                               const uint8_t *inbuf,
                               size_t in_len,
                               const n2n_mac_t sender_mac) {
  int len = 0;
  transop_cc20_t *priv = (transop_cc20_t *)arg->priv;
  (void)sender_mac;

  if (in_len >= TRANSOP_CC20_PREAMBLE_SIZE) {
    size_t rem = in_len;
    size_t idx = 0;
    uint8_t ver = 0;
    uint8_t iv[CC20_IV_SIZE];

    decode_uint8(&ver, inbuf, &rem, &idx);
    if (ver == N2N_CC20_TRANSFORM_VERSION) {
      decode_buf(iv, CC20_IV_SIZE, inbuf, &rem, &idx);
      len = (int)(in_len - TRANSOP_CC20_PREAMBLE_SIZE);
      if (len >= 0 && (size_t)len <= out_len) {
        cc20_crypt(outbuf, inbuf + TRANSOP_CC20_PREAMBLE_SIZE, (size_t)len, iv, priv->ctx);
        arg->rx_cnt++;
      } else {
        len = 0;
      }
    } else {
      traceEvent(TRACE_ERROR, "decode_cc20 unsupported ChaCha20 version %u.", ver);
    }
  } else {
    traceEvent(TRACE_ERROR, "decode_cc20 inbuf wrong size (%u) to decrypt.", (unsigned)in_len);
  }

  return len;
}

static int setup_cc20_key(transop_cc20_t *priv, const uint8_t *key, ssize_t key_size) {
  uint8_t key_mat_buf[N2N_SHA256_DIGEST_LENGTH];
  n2n_sha256(key, (size_t)key_size, key_mat_buf);
  if (cc20_init(key_mat_buf, &priv->ctx) != 0) {
    return -1;
  }
  traceEvent(TRACE_DEBUG, "ChaCha20 key setup completed (pure C)");
  return 0;
}

static void transop_tick_cc20(n2n_trans_op_t *arg, time_t now) { (void)arg; (void)now; }

int n2n_transop_cc20_init(const n2n_edge_conf_t *conf, n2n_trans_op_t *ttt) {
  transop_cc20_t *priv;
  const u_char *encrypt_key = (const u_char *)conf->encrypt_key;
  size_t encrypt_key_len = strlen(conf->encrypt_key);

  memset(ttt, 0, sizeof(*ttt));
  ttt->transform_id = N2N_TRANSFORM_ID_CHACHA20;
  ttt->tick = transop_tick_cc20;
  ttt->deinit = transop_deinit_cc20;
  ttt->fwd = transop_encode_cc20;
  ttt->rev = transop_decode_cc20;

  priv = (transop_cc20_t *)calloc(1, sizeof(transop_cc20_t));
  if (!priv) {
    traceEvent(TRACE_ERROR, "cannot allocate transop_cc20_t memory");
    return -1;
  }
  ttt->priv = priv;

  return setup_cc20_key(priv, encrypt_key, (ssize_t)encrypt_key_len);
}

#endif /* N2N_HAVE_CC20 */
