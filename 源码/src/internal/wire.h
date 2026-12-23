#pragma once
#include "core.h"
/* Same client state machine for the role API and optional stage timings. */
FidoStatus client_run(const char *,bool,const char *,const byte [32],const byte [32],
                      const byte *,size_t,const FidoFrame *,DeviceCall,void *,FidoFrame *,
                      uint64_t *bound_at);
bool deliver_fixed(Device *,MessageKind,const void *,void *,size_t);

size_t pack_challenge(const Challenge *,byte *);
bool unpack_challenge(const byte *,size_t,bool,bool,Challenge *);
size_t pack_response(const Response *,bool,byte *);
bool unpack_response(const byte *,size_t,bool,bool,Response *);
