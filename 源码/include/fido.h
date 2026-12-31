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

/* 仅首次注册时设置 PIN。每次操作重新绑定，一把绑定密钥只授权一条命令。 */
EVP_PKEY *device_reboot(void);
bool setup_offer(EVP_PKEY *boot, byte offer[POINT]);
bool setup_client(const byte offer[POINT], const char *pin, PinRecord *record);
bool setup_device(Device *d, EVP_PKEY *boot, const PinRecord *record);
bool bind_start(Pending *pending, const char *pin);
bool bind_device(const Device *d, const Request *request, Reply *reply, byte k[32]);
void bind_finish(Pending *pending, const Reply *reply, byte confirm[32], byte bs[32]);
bool bind_confirm(byte k[32], const Request *request, const Reply *reply,
                  const byte confirm[32], byte bs[32]);
void auth(byte bs[32], const Frame *command, byte tag[32]);
bool validate(byte bs[32], const Frame *command,
              const byte tag[32], bool (*touch)(void));

/* Session 和 Client 分别保存服务器、客户端在等待响应时需要的状态。
 * tb 由运行环境提供给两端。nonce 是双因子登录时服务器发出的随机数 n。 */
typedef struct {
    byte tb[32], phi[MAX_CT], key[32], nonce[32], uv;
    Offers offers;
} Session;
typedef struct {
    byte tb[32], uid[32], nonce[32], ot_sk[MAX_SK];
} Client;

/* WebAuthn 的四帧依次为 challenge、cmd、answer、response。 */
bool server_challenge(Account *s, bool reg, bool uv, const byte tb[32],
                      Session *session, Frame *challenge);
bool client_command(Client *c, bool reg, bool dual, const byte tb[32],
                    const Frame *challenge, Frame *cmd);
bool device_reply(Device *d, bool reg, const Frame *cmd,
                  bool (*verify_user)(void), Frame *answer);
/* 单因子时 site_pk 和 feature 均传 NULL，双因子时同时提供。 */
bool client_response(Client *c, bool reg, const Frame *answer, const byte *site_pk,
                     const byte *feature, Frame *response);
/* 返回值是最终判定。登录时只要 *first_ok 为真，就要保存新计数值。 */
bool server_verify(Account *s, bool reg, const Session *session,
                   const Frame *response, bool *first_ok);
uint64_t counter(const byte count[8]);
