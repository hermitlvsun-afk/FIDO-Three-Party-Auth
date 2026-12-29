/* ProjectTempo A1-768 两条消息的适配。第三条确认由 src/ctap.c 处理。 */
#include "pake.h"
#include "../vendor/tempo/pake.h"
#include <sodium.h>

_Static_assert(sizeof(Request)==32+MSG1_LEN && sizeof(Reply)==MSG2_LEN &&
               sizeof(((Pending *)0)->pk)==KYBER_PUBLICKEYBYTES &&
               sizeof(((Pending *)0)->sk)==KYBER_SECRETKEYBYTES &&
               KYBER_SYMBYTES==32, "ProjectTempo A1-768 sizes");

void pake_start(Pending *p) {
    initStart(p->request.msg1,p->pk,p->sk,p->pw,p->request.sid);
}

bool pake_reply(const Request *a,const byte pw[32],Reply *b,byte k[32]) {
    /* msg1 = u || v || rho。保持原项目对编码系数的检查。 */
    if(!canonical(a->msg1+KYBER_SYMBYTES,KYBER_K*KYBER_N)) return false;
    resp(k,b->msg2,a->msg1,pw,a->sid);
    return true;
}

void pake_finish(const Pending *p,const Reply *b,byte k[32]) {
    /* 作者的 initEnd 仅在标签匹配时覆盖 k，失配时保留独立随机值。
     * 两种情况都由 Bind 发出确认符，交给认证器决定是否接受。 */
    randombytes_buf(k,32);
    (void)initEnd(k,b->msg2,p->request.msg1,p->pk,p->sk,p->pw,p->request.sid);
}
