#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <openssl/types.h>
#include "pake.h"

/* 一个站点、一个账户、一个认证器。只有 Device 和 Account 需要跨进程保存。
 * 所有持久字段都是字节串，不保存指针、会话密钥或上电时的 ECDH 私钥。 */
enum { POINT=97, PIN_PAD=64, IV=16, ENC=IV+PIN_PAD, BIO_BYTES=64,
       MAX_PK=1568, MAX_SK=3168, MAX_CT=1568, BOX_OVERHEAD=24+16,
       REF_SIZE=MAX_CT+BOX_OVERHEAD+BIO_BYTES };
typedef struct { byte pk[POINT], encrypted[ENC], tag[32]; } PinRecord;
/* kem 为模块秩 2/3/4，对应 ML-KEM-512/768/1024。 */
enum { HMAC512_256=1 };
typedef struct { byte kem, mac; } Algorithm;
typedef struct { Algorithm pair[3]; } Offers;
typedef struct { byte data[6144]; size_t len; } Frame;
typedef struct {
    byte pin_hash[32], rp[32], uid[32], cid[32], count[8], dual;
    Algorithm alg;
    byte sk[MAX_SK], mask[BIO_BYTES];
} Device;
typedef struct {
    byte uid[32], cid[32], count[8], dual;
    Algorithm alg;
    Offers policy;
    byte pk[MAX_PK], site_pk[MAX_PK], site_sk[MAX_SK], reference[REF_SIZE];
} Account;

/* CTAP，图 17。Setup 用两条消息，后续每次操作重新 Bind。 */
EVP_PKEY *device_reboot(void);
bool setup_offer(EVP_PKEY *, byte offer[POINT]);
bool setup_client(const byte offer[POINT], const char *pin, PinRecord *);
bool setup_device(Device *, EVP_PKEY *, const PinRecord *);
bool bind_start(Pending *, const char *pin);
bool bind_device(const Device *, const Request *, Reply *, byte k[32]);
void bind_finish(Pending *, const Reply *, byte confirm[32], byte bs[32]);
bool bind_confirm(byte k[32], const Request *, const Reply *, const byte confirm[32], byte bs[32]);
void auth(byte bs[32], const Frame *command, byte tag[32]);
bool validate(byte bs[32], const Frame *command, const byte tag[32], bool (*touch)(void));

/* 每次操作的新状态。客户端保留 data 和 n，认证器只收到 data 的摘要。 */
typedef struct {
    byte ch[32], tb[32], phi[MAX_CT], key[32], nonce[32], uv;
    Offers offers;
} Session;
typedef struct {
    byte data[64], uid[32], nonce[32], ot_sk[MAX_SK];
} Client;

/* WebAuthn，图 31、34、35。register 与 login 共用这五步。 */
bool server_challenge(Account *, bool reg, bool uv, const byte tb[32], Session *, Frame *);
bool client_command(Client *, bool reg, bool dual, const byte tb[32], const Frame *, Frame *);
bool device_reply(Device *, bool reg, const Frame *, bool (*verify_user)(void), Frame *);
bool client_response(Client *, bool reg, const Frame *, const byte *site_pk,
                     const byte *feature, Frame *);
bool server_verify(Account *, bool reg, const Session *, const Frame *, bool *first_ok);
uint64_t counter(const byte count[8]);
