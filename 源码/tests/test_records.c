#include "core.h"
#include "fido.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char rp[]="example.org",pin[]="123456";
static byte tb[32]={1},bio[64]={0};
static bool present(void *ctx,const char *name,bool reg) {
    (void)ctx; (void)name; (void)reg; return true;
}
static FidoStatus forward(void *op,const FidoFrame *tx,FidoFrame *rx) {
    return device_step(op,tx,rx);
}
static size_t transfer(void *ctx,MessageKind kind,const byte *src,byte *dst,size_t n) {
    if(kind==*(MessageKind *)ctx) return 0;
    memcpy(dst,src,n); return n;
}
static void split(Server *s,Device *d,const byte *fp,bool dual,bool reg,bool interrupt) {
    ServerOp *server=NULL;
    DeviceOp *device=NULL;
    FidoFrame a,b;
    assert(device_start(d,rp,reg,&device)==FIDO_OK);
    assert(device_select(d,0)==FIDO_STATE);
    assert(server_start(s,tb,reg,&server,&a)==FIDO_OK);
    assert(client_respond(rp,reg,pin,fp,tb,dual?bio:NULL,dual?64:0,&a,forward,device,&b)==FIDO_OK);
    assert(selected_record(d)->registered);
    if(reg) assert(!s->registered);
    bool changed=false;
    assert(device_finish_ex(device,&changed)==FIDO_OK && changed);
    FidoStatus result=server_finish(server,interrupt?NULL:&b);
    assert(result==(interrupt?FIDO_DENIED:FIDO_OK));
}
static FidoStatus login(Server *s,Device *d,bool dual) {
    return transact(s,d,rp,pin,tb,32,false,dual?bio:NULL,dual?64:0,NULL);
}
static void exercise(bool dual) {
    byte fp[32],keys[4][32]={{1},{2},{3},{4}};
    Device *d=device_issue(present,NULL,fp);
    FidoSite *site=site_new(rp,dual,150);
    Server *a=account_new(site),*b=account_new(site);
    assert(a && b && a->site==b->site && provision(d,fp,pin)==FIDO_OK);
    assert(device_select(d,1)==FIDO_STATE);
    assert(device_select(d,2)==FIDO_ARGUMENT);
    DeviceOp *cancel=NULL;
    assert(device_start(d,rp,true,&cancel)==FIDO_OK);
    assert(device_finish(cancel)==FIDO_DENIED);
    assert(!d->device.registered && !a->registered && !d->busy);
    split(a,d,fp,dual,true,false);
    assert(login(a,d,dual)==FIDO_OK);
    split(a,d,fp,dual,false,true);
    assert(d->device.count==2 && a->count==1);
    MessageKind stop=RESPONSE;
    assert(device_transport(d,transfer,&stop)==FIDO_OK);
    assert(login(a,d,dual)==FIDO_DENIED && d->device.count==3 && a->count==1);
    stop=TEMPO_REPLY;
    assert(login(a,d,dual)==FIDO_DENIED && d->device.count==3 && a->count==1);
    assert(device_transport(d,NULL,NULL)==FIDO_OK);
    assert(device_select(d,1)==FIDO_OK);
    assert(transact(b,d,rp,pin,tb,32,true,dual?bio:NULL,dual?64:0,NULL)==FIDO_OK);
    split(b,d,fp,dual,false,false);
    assert(b->count==1 && d->device.count==3 && a->count==1);
    if(dual) {
        memset(bio,255,sizeof bio);
        assert(login(b,d,true)==FIDO_DENIED);
        assert(selected_record(d)->count==2 && b->count==1);
        memset(bio,0,sizeof bio);
    }
    size_t dn=device_records_size(d),sn=site_blob_size(),an=account_blob_size();
    byte *db=malloc(dn),*sb=malloc(sn),*ab=malloc(an),*bb=malloc(an);
    assert(db && sb && ab && bb && dn>device_blob_size());
    for(unsigned g=1;g<=3;g++) {
        assert(device_save(d,keys[0],g,db,dn)==FIDO_OK);
        assert(site_save(site,keys[1],g,sb,sn)==FIDO_OK);
        assert(account_save(a,keys[2],g,ab,an)==FIDO_OK);
        assert(account_save(b,keys[3],g,bb,an)==FIDO_OK);
        site_free(site); server_free(a); server_free(b); device_free(d);
        assert(!site_restore("other.org",dual,150,keys[1],g,sb,sn));
        site=site_restore(rp,dual,150,keys[1],g,sb,sn);
        a=account_new(site); b=account_new(site); d=device_new(present,NULL);
        assert(device_load(d,keys[0],g,db,dn)==FIDO_OK);
        assert(account_load(a,keys[2],g+1,ab,an)==FIDO_DENIED);
        assert(account_load(a,keys[2],g,ab,an)==FIDO_OK);
        assert(account_load(b,keys[3],g,bb,an)==FIDO_OK);
        assert(login(a,d,dual)==FIDO_OK && a->count==3+g);
        assert(device_select(d,1)==FIDO_OK);
        split(b,d,fp,dual,false,false);
        assert(b->count==1+g+dual);
    }
    free(db); free(sb); free(ab); free(bb);
    server_free(a); server_free(b); site_free(site); device_free(d);
}
/* Exercise three independent failure points after the token has replied. */
static void interrupted_registration(bool dual) {
    for (int scenario=0; scenario<3; ++scenario) {
        byte fp[32],key[32]={5};
        Device *d=device_issue(present,NULL,fp);
        Server *s=server_new(rp,dual,150);
        assert(d && s && provision(d,fp,pin)==FIDO_OK);
        if (scenario==0) {
            split(s,d,fp,dual,true,true); /* no response at the server */
        } else if (scenario==1) {
            MessageKind stop=RESPONSE;
            assert(device_transport(d,transfer,&stop)==FIDO_OK);
            assert(transact(s,d,rp,pin,tb,32,true,dual?bio:NULL,dual?64:0,NULL)==FIDO_DENIED);
            assert(device_transport(d,NULL,NULL)==FIDO_OK);
        } else {
            DeviceOp *op=NULL;
            ServerOp *srv=NULL;
            FidoFrame a,b;
            byte other_channel[32]={2};
            assert(device_start(d,rp,true,&op)==FIDO_OK);
            assert(server_start(s,tb,true,&srv,&a)==FIDO_OK);
            assert(client_respond(rp,true,pin,fp,other_channel,dual?bio:NULL,
                                  dual?64:0,&a,forward,op,&b)==FIDO_OK);
            assert(d->device.registered && !s->registered);
            assert(device_finish(op)==FIDO_OK);
            assert(server_finish(srv,&b)==FIDO_DENIED);
        }
        assert(d->device.registered && !s->registered && !d->busy && !s->busy);
        DeviceOp *op=NULL;
        assert(device_start(d,rp,true,&op)==FIDO_STATE);
        size_t len=device_records_size(d);
        byte *blob=malloc(len);
        Device *copy=device_new(present,NULL);
        assert(blob && copy && device_save(d,key,1,blob,len)==FIDO_OK);
        assert(device_load(copy,key,1,blob,len)==FIDO_OK);
        assert(copy->device.registered && !memcmp(d->device.cid,copy->device.cid,32));
        assert(device_select(copy,1)==FIDO_OK);
        split(s,copy,fp,dual,true,false);
        assert(login(s,copy,dual)==FIDO_OK);
        assert(!memcmp(d->device.cid,copy->device.cid,32));
        free(blob); device_free(copy); device_free(d); server_free(s);
    }
}
/* Delete an interior record, restore, reuse it, then trim only an empty tail.
 * Only public entry points are used. All accounts are disposable test data. */
static void lifecycle(bool dual) {
    byte fp[32], key[32]={6}, sample[64]={0};
    Device *d=device_issue(present,NULL,fp);
    FidoSite *site=site_new(rp,dual,150);
    Server *accounts[6]={0};
    FidoRecordInfo info[6], remote, slot;
    FidoProgress event;
    assert(d && site && !device_slot_count(d));
    assert(provision(d,fp,pin)==FIDO_OK);
    for (size_t i=0;i<6;i++) {
        accounts[i]=account_new(site);
        assert(accounts[i] && device_select(d,i)==FIDO_OK);
        assert(transact_ex(accounts[i],d,rp,pin,tb,32,true,dual?sample:NULL,
                           dual?64:0,NULL,&event)==FIDO_OK);
        assert(event.device_committed && event.server_received && event.server_accepted);
        assert(device_record_info(d,i,&info[i])==FIDO_OK && info[i].registered);
        assert(server_record_info(accounts[i],&remote)==FIDO_OK && remote.registered);
        assert(!memcmp(info[i].credential_id,remote.credential_id,32));
    }
    assert(device_slot_count(d)==6);
    assert(device_record_info(d,6,&slot)==FIDO_ARGUMENT);
    DeviceOp *op=NULL;
    assert(device_start(d,rp,false,&op)==FIDO_OK);
    assert(device_record_info(d,1,&slot)==FIDO_STATE);
    assert(device_clear_record(d,1,info[1].credential_id)==FIDO_STATE);
    assert(device_finish(op)==FIDO_DENIED);
    assert(device_clear_record(d,1,info[0].credential_id)==FIDO_DENIED);
    assert(device_clear_record(d,1,info[1].credential_id)==FIDO_OK);
    assert(device_clear_record(d,1,info[1].credential_id)==FIDO_STATE);
    size_t n=device_records_size(d);
    byte *blob=malloc(n);
    assert(blob && device_save(d,key,7,blob,n)==FIDO_OK);
    device_free(d);
    d=device_new(present,NULL);
    assert(d && device_load(d,key,7,blob,n)==FIDO_OK);
    free(blob);
    assert(device_slot_count(d)==6 && device_record_info(d,1,&slot)==FIDO_OK);
    assert(!slot.registered && slot.counter==0);
    for (size_t i=0;i<6;i++) if (i!=1) {
        assert(device_select(d,i)==FIDO_OK && login(accounts[i],d,dual)==FIDO_OK);
        assert(device_record_info(d,i,&slot)==FIDO_OK && slot.counter==1);
        assert(!memcmp(slot.credential_id,info[i].credential_id,32));
    }
    server_free(accounts[1]);
    accounts[1]=account_new(site);
    assert(device_select(d,1)==FIDO_OK);
    split(accounts[1],d,fp,dual,true,false);
    assert(device_clear_record(d,1,info[1].credential_id)==FIDO_DENIED);
    assert(login(accounts[1],d,dual)==FIDO_OK);
    assert(device_select(d,5)==FIDO_OK);
    assert(device_clear_record(d,5,info[5].credential_id)==FIDO_OK);
    assert(device_slot_count(d)==5 && device_records_size(d)<n);
    assert(login(accounts[0],d,dual)==FIDO_OK);
    assert(device_select(d,5)==FIDO_OK && device_record_info(d,5,&slot)==FIDO_OK);
    assert(!slot.registered && device_records_size(d)==n);
    if (dual) {
        memset(sample,255,64);
        assert(device_select(d,0)==FIDO_OK);
        assert(transact_ex(accounts[0],d,rp,pin,tb,32,false,sample,64,NULL,&event)==FIDO_DENIED);
        assert(event.device_committed && event.device_state_changed && event.server_received && !event.server_accepted);
    }
    assert(transact_ex(accounts[0],d,rp,pin,tb,0,false,NULL,0,NULL,&event)==FIDO_ARGUMENT);
    assert(!event.device_committed && !event.server_received && !event.server_accepted);
    for (size_t i=0;i<6;i++) server_free(accounts[i]);
    device_free(d); site_free(site);
}
/* Only a binding accepted by the device changes the saved attempt count.
 * Reopen snapshots to check the output flag against actual persistent state. */
static void progress_on_cancel(bool dual) {
    byte fp[32],key[32]={7};
    Device *d=device_issue(present,NULL,fp);
    Server *s=server_new(rp,dual,150);
    assert(d && s && provision(d,fp,pin)==FIDO_OK);
    size_t n=device_records_size(d);
    byte *blob=malloc(n);
    assert(blob);
    MessageKind stages[]={CHALLENGE,TEMPO_REQUEST,TEMPO_REPLY};
    FidoProgress p;
    for(unsigned i=0;i<3;i++) {
        assert(device_transport(d,transfer,&stages[i])==FIDO_OK);
        assert(transact_ex(s,d,rp,pin,tb,32,true,dual?bio:NULL,dual?64:0,NULL,&p)==FIDO_DENIED);
        assert(!p.device_committed && !p.server_received && !p.server_accepted);
        assert(p.device_state_changed==(stages[i]==TEMPO_REPLY));
        assert(device_save(d,key,i,blob,n)==FIDO_OK);
        device_free(d);
        d=device_new(present,NULL);
        assert(d && device_load(d,key,i,blob,n)==FIDO_OK);
        assert(d->authorization.failures==(unsigned)p.device_state_changed);
    }
    DeviceOp *op=NULL;
    bool changed=true;
    assert(device_start(d,rp,true,&op)==FIDO_OK);
    assert(device_finish_ex(op,&changed)==FIDO_DENIED && !changed);
    assert(transact_ex(s,d,rp,pin,tb,32,true,dual?bio:NULL,dual?64:0,NULL,&p)==FIDO_OK);
    assert(p.device_committed && p.device_state_changed && p.server_accepted);
    assert(d->authorization.failures==0);
    assert(transact_ex(s,d,rp,pin,tb,32,true,dual?bio:NULL,dual?64:0,NULL,&p)==FIDO_STATE);
    assert(!p.device_committed && !p.device_state_changed && !p.server_received && !p.server_accepted);
    free(blob);
    server_free(s);
    device_free(d);
}

int main(void) {
    assert(fido_init()==FIDO_OK);
    assert(fido_credential_profile()==FIDO_MLKEM);
    progress_on_cancel(false); progress_on_cancel(true);
    lifecycle(false); lifecycle(true);
    interrupted_registration(false); interrupted_registration(true);
    exercise(false); exercise(true);
    puts("Shared site, multiple credentials, role interfaces and counter recovery passed");
}
