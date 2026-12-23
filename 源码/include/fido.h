#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
typedef struct Device Device;
typedef struct Server Server;
typedef struct FidoSite FidoSite;

typedef enum {
    FIDO_OK, FIDO_ARGUMENT, FIDO_STATE, FIDO_INIT, FIDO_PRESENCE,
    FIDO_DENIED, FIDO_LOCKED, FIDO_INTERNAL, FIDO_UNCONFIRMED
} FidoStatus;
typedef bool (*Presence)(void *context,const char *rp,bool enroll);

/* Initialize once before allocating objects. Serialize operations on each object. */
FidoStatus fido_init(void);
/* Credential profile of the linked library. The setup profile is fixed. */
unsigned fido_credential_profile(void);
Device *device_new(Presence check,void *context);
Server *server_new(const char *rp,bool dual,unsigned threshold);
void device_free(Device *);
void server_free(Server *);

/* Shared site policy and keys. Accounts retain their own references.
 * Serialize creation, release and snapshots of accounts sharing a site. */
FidoSite *site_new(const char *rp, bool dual, unsigned threshold);
void site_free(FidoSite *);
Server *account_new(FidoSite *);

/* Issuance simulates factory key generation. Publish the 32-byte fingerprint
 * via an authenticated inventory. device_new alone is for state restoration. */
#define FIDO_SETUP_CONTEXT "urn:tempo:pin-setup"
Device *device_issue(Presence,void *,uint8_t fingerprint[32]);

typedef struct { size_t len; uint8_t data[8192]; } FidoFrame;

/* First-use setup across separate processes. Only transfer data[0..len).
 * Start each side once. Use distinct input and output frames at each step.
 * Device start -> OFFER, client step -> KEM, device step -> PROOF.
 * Client step verifies PROOF and prepares RECORD. Confirm presence on the
 * device before sending RECORD. Device step commits and returns RECEIPT.
 * Always finish both live handles once, including on cancellation. */
typedef struct SetupDevice SetupDevice;
typedef struct SetupClient SetupClient;
FidoStatus setup_device_start(Device *,SetupDevice **,FidoFrame *offer);
FidoStatus setup_client_start(const uint8_t trusted_fingerprint[32],const char *client_pin,
                              SetupClient **);
FidoStatus setup_client_step(SetupClient *,const FidoFrame *in,FidoFrame *out);
FidoStatus setup_device_step(SetupDevice *,const FidoFrame *in,FidoFrame *out);
FidoStatus setup_device_confirm(SetupDevice *);
/* Device finish reports the local write. After preparing RECORD a missing
 * or invalid receipt gives the client FIDO_UNCONFIRMED. Pass NULL to cancel. */
FidoStatus setup_device_finish(SetupDevice *);
FidoStatus setup_client_finish(SetupClient *,const FidoFrame *receipt);

/* Registration and authentication across three processes (src/roles.c).
 * Start the device before requesting the challenge. The client and server
 * supply the same 32-byte channel binding for this connection. */
/* Post-provisioning, synchronous, one outstanding operation per object.
 * Carry only data[0..len) across the transport, never the C structures.
 * The second successful device_step commits the credential or counter
 * before the device response leaves the authenticator. No server decision
 * is sent back to the device. Each finish consumes its own handle once. */
typedef struct ServerOp ServerOp;
typedef struct DeviceOp DeviceOp;
typedef FidoStatus (*DeviceCall)(void *,const FidoFrame *,FidoFrame *);

FidoStatus server_start(Server *,const uint8_t channel[32],bool enroll,ServerOp **,FidoFrame *);
FidoStatus server_finish(ServerOp *,const FidoFrame *response); /* NULL response cancels */
FidoStatus device_start(Device *,const char *rp,bool enroll,DeviceOp **);
FidoStatus device_step(DeviceOp *,const FidoFrame *,FidoFrame *);
/* Release local state. Returns FIDO_OK if a response was produced,
 * FIDO_DENIED on cancellation before reply. Never rolls back a credential. */
FidoStatus device_finish(DeviceOp *);
/* Alternative to device_finish. Optional changed output refers to persistent
 * device fields, including authorization attempts on interrupted operations. */
FidoStatus device_finish_ex(DeviceOp *,bool *changed);
/* The client uses the registered device fingerprint. Select single factor
 * with NULL/0, dual factor with 64 bytes. The two DeviceCall invocations
 * are synchronous. Record transport errors in ctx for application diagnostics.
 * On FIDO_OK, send the response and wait for the server decision. */
FidoStatus client_respond(const char *rp,bool enroll,const char *pin,
                          const uint8_t fingerprint[32],const uint8_t channel[32],
                          const uint8_t *feature,size_t feature_len,const FidoFrame *challenge,
                          DeviceCall call,void *ctx,FidoFrame *response);

/* Slot 0 is selected initially. Select the next index to append a credential.
 * Keep the account-to-index mapping with the application. */
FidoStatus device_select(Device *, size_t index);
size_t device_records_size(const Device *);
/* Metadata only. The slot count includes empty slots. Do not infer server
 * registration from a local credential. Compare IDs after checking both roles. */
typedef struct {
    bool registered, dual;
    uint8_t credential_id[32];
    uint64_t counter;
} FidoRecordInfo;
size_t device_slot_count(const Device *);
FidoStatus device_record_info(const Device *,size_t index,FidoRecordInfo *);
FidoStatus server_record_info(const Server *,FidoRecordInfo *);
/* Local removal only, after application approval and reconciliation. Requires
 * the exact current ID. Other slot numbers are stable. Save the new snapshot. */
FidoStatus device_clear_record(Device *,size_t index,const uint8_t expected_id[32]);

/* Persist each role separately. Use dedicated per-object storage keys and a
 * trusted generation counter. Restore only into a newly allocated object. */
size_t device_blob_size(void);
size_t server_blob_size(void);
FidoStatus device_save(const Device *,const uint8_t key[32],uint64_t generation,uint8_t *,size_t);
FidoStatus server_save(const Server *,const uint8_t key[32],uint64_t generation,uint8_t *,size_t);
FidoStatus device_load(Device *,const uint8_t key[32],uint64_t generation,const uint8_t *,size_t);
FidoStatus server_load(Server *,const uint8_t key[32],uint64_t generation,const uint8_t *,size_t);

/* For shared sites, persist the site once and each account separately. */
size_t site_blob_size(void);
size_t account_blob_size(void);
FidoStatus site_save(const FidoSite *, const uint8_t key[32],uint64_t generation,uint8_t *,size_t);
FidoSite *site_restore(const char *rp,bool dual,unsigned threshold,const uint8_t key[32],
                       uint64_t generation,const uint8_t *,size_t);
FidoStatus account_save(const Server *,const uint8_t key[32],uint64_t generation,uint8_t *,size_t);
FidoStatus account_load(Server *,const uint8_t key[32],uint64_t generation,const uint8_t *,size_t);

/* Local examples, tests and benchmarks (manual, Appendix A).
 * These convenience calls share one address space and remain available
 * to existing applications. Separate roles use DeviceCall above. */
typedef struct {
    uint64_t challenge, bind, response, verify, token, server;
} Timings;
FidoStatus provision(Device *,const uint8_t trusted_fingerprint[32],const char *client_pin);

/* One-call registration or login. A failure after the device replies
 * can still leave a local credential or an incremented counter.
 * Both transact() and client_respond() take
 * 64 feature bytes in dual mode, or NULL and length 0 in single mode. */
FidoStatus transact(Server *,Device *,const char *rp,const char *pin,
                    const uint8_t *channel,size_t channel_len,bool enroll,
                    const uint8_t *feature,size_t feature_len,Timings *);

/* Progress is reset on every call. Device commit means credential/counter
 * updated in memory. device_state_changed also covers a changed authorization
 * attempt count. Persist the device on this flag even on failure. A missing
 * server result must never trigger automatic deletion. Recompile users of
 * this structure when updating the library. */
typedef struct {
    bool device_committed, server_received, server_accepted;
    bool device_state_changed;
} FidoProgress;
FidoStatus transact_ex(Server *,Device *,const char *rp,const char *pin,
                       const uint8_t *channel,size_t channel_len,bool enroll,
                       const uint8_t *feature,size_t feature_len,Timings *,FidoProgress *);

/* Transport callback for provision() and transact(). Return exactly length bytes or fail. */
typedef enum { CHALLENGE, TEMPO_REQUEST, TEMPO_REPLY, RESPONSE, PIN_OFFER, PIN_KEM,
               PIN_PROOF, PIN_RECORD, PIN_RECEIPT, MESSAGE_COUNT } MessageKind;
typedef size_t (*Transport)(void *,MessageKind,const uint8_t *send,uint8_t *receive,size_t length);
FidoStatus device_transport(Device *,Transport,void *);
