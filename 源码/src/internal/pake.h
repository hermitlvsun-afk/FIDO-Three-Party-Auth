#pragma once
#include "kem.h"

/* sid 由 Bind 传送，msg1 和 msg2 的字节顺序完全交给 ProjectTempo。 */
typedef struct { byte sid[32], msg1[1216]; } Request;
typedef struct { byte msg2[1120]; } Reply;
typedef struct { Request request; byte pw[32], pk[1184], sk[2400]; } Pending;

void pake_start(Pending *);
bool pake_reply(const Request *, const byte pw[32], Reply *, byte k[32]);
void pake_finish(const Pending *, const Reply *, byte k[32]);
