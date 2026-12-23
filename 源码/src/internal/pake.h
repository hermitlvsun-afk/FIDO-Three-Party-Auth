#pragma once
#include "kem.h"
enum { T_BYTES=1152, EPK=1184, R_BYTES=96, TAG_BYTES=64 };
typedef struct { byte sid[32], u[R_BYTES], v[T_BYTES], rho[32]; } Request;
typedef struct { byte ct[1088], tag[TAG_BYTES]; } Reply;
typedef struct { byte sid[32], roles[2], id[32], pw[32]; } Context;
typedef struct { Request request; Context ctx; byte pk[EPK], sk[2400]; } Pending;
bool pake_start(Pending *, const byte pw[32], const byte id[32]);
bool pake_reply(const Request *, const byte pw[32], const byte id[32], Reply *, byte key[32]);
bool pake_finish(Pending *, const Reply *, byte key[32]);
