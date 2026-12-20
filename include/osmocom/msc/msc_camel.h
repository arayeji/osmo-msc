/* CAMEL control of mobile-originated calls: before a roamer's outgoing call is
 * set up, ask the gsmSSF (in the IWF) whether it may start; report answer and
 * end; release when told. Off unless "camel-ssf remote" is configured. */
#pragma once

#include <stdbool.h>
#include <stdint.h>

struct vty;
struct gsm_trans;
struct gsm_network;

enum msc_camel_state {
	MSC_CAMEL_NONE = 0,	/* not asked */
	MSC_CAMEL_ASKING,	/* call is held */
	MSC_CAMEL_GO,		/* allowed, the gsmSSF has no further interest */
	MSC_CAMEL_CONTROLLED,	/* allowed, the gsmSSF awaits answer and end */
	MSC_CAMEL_DONE,		/* refused, or end reported */
};

/* How a call ended; values are on the wire (ssf_end_t in the IWF). */
enum msc_camel_end {
	MSC_CAMEL_END_CALLER = 1,
	MSC_CAMEL_END_CALLED,
	MSC_CAMEL_END_BUSY,
	MSC_CAMEL_END_NO_ANSWER,
	MSC_CAMEL_END_ROUTE_FAILURE,
	MSC_CAMEL_END_ABANDON,
};

/* Call before starting the assignment of an MO call (trans->cc.msg holds the
 * MNCC_SETUP_IND). True: the call is held, gsm48_cc_camel_go() or
 * gsm48_cc_camel_release() follows later, never from inside this function. */
bool msc_camel_hold(struct gsm_trans *trans);
static inline bool msc_camel_is_held(enum msc_camel_state s) { return s == MSC_CAMEL_ASKING; }

void msc_camel_answer(struct gsm_trans *trans);
/* First call counts, later ones are ignored. by_ms: the MS ended it. */
void msc_camel_end(struct gsm_trans *trans, bool by_ms, int cause);

/* Implemented by gsm_04_08_cc.c. Both may free trans. */
void gsm48_cc_camel_go(struct gsm_trans *trans);
void gsm48_cc_camel_release(struct gsm_trans *trans, int cause);

/* ip NULL: off */
int msc_camel_set_remote(struct gsm_network *net, const char *ip, uint16_t port);
int msc_camel_add_prefix(const char *prefix);
void msc_camel_set_fallback(bool allow);

void msc_camel_vty_init(void);
void msc_camel_vty_write(struct vty *vty);
