#include "ctap.h"
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <sodium.h>
#include <stdlib.h>
#include <string.h>

/* Use the complete, fixed-width X coordinate, including leading zeros.
 * P-384 is a project choice. The CTAP 2.1 PIN/UV protocols use P-256. */
#define SETUP_GROUP "secp384r1"
enum { COORD=48 };
typedef struct { byte hmac[32], aes[32]; } Keys;
_Static_assert(POINT==1+2*COORD && sizeof(PinRecord)==209, "P-384 setup sizes");

/* The local frame carries SEC1 0x04 || x || y, not a CBOR COSE_Key. */
static bool public_point(EVP_PKEY *key,byte out[POINT]) {
    size_t n=0;
    return EVP_PKEY_get_octet_string_param(key,OSSL_PKEY_PARAM_PUB_KEY,out,POINT,&n)==1 &&
           n==POINT && out[0]==4;
}

static bool derive(Keys *keys,EVP_PKEY *own,const byte point[POINT]) {
    if(point[0]!=4) return false;
    char group[]=SETUP_GROUP;
    OSSL_PARAM params[]={
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,group,0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,(void *)point,POINT),
        OSSL_PARAM_construct_end()
    };
    EVP_PKEY *peer=NULL;
    EVP_PKEY_CTX *import=EVP_PKEY_CTX_new_from_name(NULL,"EC",NULL);
    EVP_PKEY_CTX *ctx=EVP_PKEY_CTX_new_from_pkey(NULL,own,NULL);
    byte z[COORD],prk[32];
    const byte salt[32]={0};
    static const char hmac[]="CTAP2 HMAC key",aes[]="CTAP2 AES key";
    size_t n=sizeof z;
    /* EVP_PKEY_derive_set_peer validates the imported peer public key. */
    bool ok=import && ctx && EVP_PKEY_fromdata_init(import)==1 &&
        EVP_PKEY_fromdata(import,&peer,EVP_PKEY_PUBLIC_KEY,params)==1 &&
        EVP_PKEY_derive_init(ctx)==1 && EVP_PKEY_derive_set_peer(ctx,peer)==1 &&
        EVP_PKEY_derive(ctx,z,&n)==1 && n==sizeof z &&
        !crypto_kdf_hkdf_sha256_extract(prk,salt,sizeof salt,z,sizeof z) &&
        !crypto_kdf_hkdf_sha256_expand(keys->hmac,32,hmac,sizeof hmac-1,prk) &&
        !crypto_kdf_hkdf_sha256_expand(keys->aes,32,aes,sizeof aes-1,prk);
    sodium_memzero(prk,sizeof prk);
    sodium_memzero(z,sizeof z);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    EVP_PKEY_CTX_free(import);
    return ok;
}

/* PIN/UV Auth Protocol Two encrypts a 64-byte zero-padded PIN without
 * PKCS#7 padding. The record includes a fresh IV followed by four blocks. */
static bool crypt_pin(bool encrypt,byte out[PIN_PAD],const byte in[PIN_PAD],
                      const byte key[32],const byte iv[IV]) {
    EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new();
    byte buf[PIN_PAD+EVP_MAX_BLOCK_LENGTH];
    int n=0,tail=0;
    bool ok=ctx && EVP_CipherInit_ex(ctx,EVP_aes_256_cbc(),NULL,key,iv,encrypt)==1 &&
        EVP_CIPHER_CTX_set_padding(ctx,0)==1 &&
        EVP_CipherUpdate(ctx,buf,&n,in,PIN_PAD)==1 &&
        EVP_CipherFinal_ex(ctx,buf+n,&tail)==1 && n+tail==PIN_PAD;
    if(ok) memcpy(out,buf,PIN_PAD);
    sodium_memzero(buf,sizeof buf);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

/* 每次上电生成临时密钥对，仅在首次配置 PIN 时使用。 */
EVP_PKEY *device_reboot(void) {
    return EVP_PKEY_Q_keygen(NULL, NULL, "EC", SETUP_GROUP);
}

bool setup_offer(EVP_PKEY *boot, byte offer[POINT]) {
    return public_point(boot, offer);
}

/* 首次设置 PIN 时，认证器发送 Q_T，客户端返回 Q_C、c_p 和 t_p。 */
bool setup_client(const byte offer[POINT], const char *pin, PinRecord *record) {
    byte plain[PIN_PAD]={0};
    if (!valid_pin(pin)) return false;
    memcpy(plain,pin,strlen(pin));
    EVP_PKEY *client=EVP_PKEY_Q_keygen(NULL,NULL,"EC",SETUP_GROUP);
    Keys keys;
    randombytes_buf(record->encrypted,IV);
    bool ok=client && public_point(client,record->pk) && derive(&keys,client,offer) &&
            crypt_pin(true,record->encrypted+IV,plain,keys.aes,record->encrypted) &&
            !crypto_auth_hmacsha256(record->tag,record->encrypted,ENC,keys.hmac);
    EVP_PKEY_free(client);
    sodium_memzero(plain,sizeof plain);
    sodium_memzero(&keys,sizeof keys);
    return ok;
}

bool setup_device(Device *d, EVP_PKEY *boot, const PinRecord *record) {
    byte plain[PIN_PAD];
    Keys keys;
    bool ok=derive(&keys,boot,record->pk) &&
            !crypto_auth_hmacsha256_verify(record->tag,record->encrypted,ENC,keys.hmac) &&
            crypt_pin(false,plain,record->encrypted+IV,keys.aes,record->encrypted) &&
            plain[PIN_PAD-1]==0;
    if (ok) {
        size_t len=strlen((const char *)plain);
        ok=sodium_is_zero(plain+len,PIN_PAD-len) &&
           pin_value(d->pin_hash,(const char *)plain);
    }
    sodium_memzero(plain,sizeof plain);
    sodium_memzero(&keys,sizeof keys);
    return ok;
}
