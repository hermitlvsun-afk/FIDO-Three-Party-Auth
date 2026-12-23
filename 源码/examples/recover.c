/* Public API only. Recover an unsubmitted registration on a test account.
 * Reopen the device from an encrypted snapshot. The trusted record on the
 * server is authoritative here, even if the client never received a reply. */
#include "fido.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool touch(void *context,const char *rp,bool enroll) {
    (void)context; (void)rp; (void)enroll;
    return true;
}
static size_t transmit(void *context,MessageKind kind,const uint8_t *a,uint8_t *b,size_t n) {
    if (kind == *(MessageKind *)context) return 0;  /* simulated link interruption */
    memcpy(b,a,n);
    return n;
}

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr,"recovery failed at line %d\n",__LINE__); goto done; \
} } while (0)

static int exercise(bool dual) {
    const char *rp="example.org", *pin="123456";
    uint8_t fp[32], key[32], channel[32]={1}, reference[64]={0};
    const uint8_t *feature=dual ? reference : NULL;
    size_t length=dual ? sizeof reference : 0;
    FidoProgress progress;
    FidoRecordInfo local, remote;
    MessageKind lost=CHALLENGE;
    int result=1;
    FILE *random=fopen("/dev/urandom","rb");
    Device *d=device_issue(touch,NULL,fp);
    Server *s=server_new(rp,dual,150);
    size_t size=device_blob_size();
    uint8_t *snapshot=malloc(size);
    CHECK(d && s && random && snapshot && fread(key,1,sizeof key,random)==sizeof key);
    CHECK(provision(d,fp,pin)==FIDO_OK);
    CHECK(device_transport(d,transmit,&lost)==FIDO_OK);
    CHECK(transact_ex(s,d,rp,pin,channel,32,true,feature,length,NULL,&progress)==FIDO_DENIED);
    CHECK(!progress.device_committed && !progress.server_received && !progress.server_accepted);

    CHECK(!progress.device_state_changed);
    lost=TEMPO_REPLY;
    CHECK(transact_ex(s,d,rp,pin,channel,32,true,feature,length,NULL,&progress)==FIDO_DENIED);
    CHECK(!progress.device_committed && !progress.server_received && !progress.server_accepted);
    CHECK(progress.device_state_changed);
    CHECK(device_save(d,key,1,snapshot,size)==FIDO_OK);
    device_free(d);
    d=device_new(touch,NULL);
    CHECK(d && device_load(d,key,1,snapshot,size)==FIDO_OK);
    CHECK(device_transport(d,transmit,&lost)==FIDO_OK);

    lost=RESPONSE;
    CHECK(transact_ex(s,d,rp,pin,channel,32,true,feature,length,NULL,&progress)==FIDO_DENIED);
    CHECK(progress.device_state_changed && progress.device_committed && !progress.server_received && !progress.server_accepted);
    CHECK(device_save(d,key,2,snapshot,size)==FIDO_OK);
    device_free(d);
    d=device_new(touch,NULL);
    CHECK(d && device_load(d,key,2,snapshot,size)==FIDO_OK);

    /* Only this explicitly confirmed empty account permits cleanup in this
     * demo. If the server state is unknown, keep the local record and stop. */
    CHECK(device_record_info(d,0,&local)==FIDO_OK && local.registered);
    CHECK(server_record_info(s,&remote)==FIDO_OK && !remote.registered);
    CHECK(device_clear_record(d,0,local.credential_id)==FIDO_OK);
    CHECK(device_save(d,key,3,snapshot,size)==FIDO_OK);
    CHECK(transact_ex(s,d,rp,pin,channel,32,true,feature,length,NULL,&progress)==FIDO_OK);
    CHECK(progress.device_state_changed && progress.device_committed && progress.server_received && progress.server_accepted);
    CHECK(device_record_info(d,0,&local)==FIDO_OK && local.registered);
    CHECK(server_record_info(s,&remote)==FIDO_OK && remote.registered);
    CHECK(!memcmp(local.credential_id,remote.credential_id,32));
    channel[0]=2;
    CHECK(transact(s,d,rp,pin,channel,32,false,feature,length,NULL)==FIDO_OK);
    CHECK(device_slot_count(d)==1 && device_records_size(d)==size);
    printf("recover %s: status=0 slots=1\n",dual?"dual":"single");
    result=0;
done:
    if (random) fclose(random);
    free(snapshot);
    server_free(s);
    device_free(d);
    return result;
}

int main(void) {
    return fido_init()!=FIDO_OK || exercise(false) || exercise(true);
}
