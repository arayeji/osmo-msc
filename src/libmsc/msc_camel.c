/* CAMEL control of mobile-originated calls, see msc_camel.h.
 *
 * One TCP connection to the IWF, one text line per message, REF is ours:
 *
 *   MSC -> IWF   START REF IMSI MSISDN|- INTL CALLED SAI|-
 *                ANSWER REF
 *                END REF HOW CAUSE
 *                PING
 *   IWF -> MSC   CONTINUE REF CONTROLLED
 *                CONNECT REF CONTROLLED INTL NUMBER
 *                RELEASE REF CAUSE
 *                PONG
 *
 * If the IWF cannot be asked, "camel-ssf fallback" decides. A lost connection
 * ends control of the running calls on both sides: the IWF closes its
 * dialogues, and we release those calls unless the fallback is "allow".
 */

#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <osmocom/core/linuxlist.h>
#include <osmocom/core/msgb.h>
#include <osmocom/core/select.h>
#include <osmocom/core/talloc.h>
#include <osmocom/core/timer.h>
#include <osmocom/core/utils.h>
#include <osmocom/gsm/gsm48.h>
#include <osmocom/gsm/mncc.h>
#include <osmocom/gsm/protocol/gsm_04_08.h>
#include <osmocom/netif/stream.h>
#include <osmocom/vty/command.h>
#include <osmocom/vty/vty.h>

#include <osmocom/msc/debug.h>
#include <osmocom/msc/gsm_data.h>
#include <osmocom/msc/msc_camel.h>
#include <osmocom/msc/mncc.h>
#include <osmocom/msc/transaction.h>
#include <osmocom/msc/vty.h>
#include <osmocom/vlr/vlr.h>

/* Longer than the IWF waits for the gsmSCF (tssf_ms), shorter than the 30 s
 * the MS waits for CALL PROCEEDING (T303). */
#define HOLD_S		15
#define PING_S		5
#define DEAD_PINGS	3
#define RECONNECT_S	3
#define MAX_PREFIX	32

static struct {
	struct gsm_network *net;
	char *ip;
	uint16_t port;
	char prefix[MAX_PREFIX][16];
	unsigned int n_prefix;
	bool fallback_allow;

	struct osmo_stream_cli *cli;
	bool up;
	unsigned int pings;
	struct osmo_timer_list ping;
	char rx[512];
	size_t rx_len;
	uint32_t ref;

	struct {
		uint64_t asked, allowed, refused, released, fallback, timeout;
	} st;
} g;

/* Never depend on the IWF for these, however the MS sets them up. */
static const char *const free_numbers[] = { "110", "112", "115", "125" };

static void hold_expired(void *data);

static void tx(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void tx(const char *fmt, ...)
{
	struct msgb *msg;
	va_list ap;
	int n;

	if (!g.up)
		return;
	msg = msgb_alloc(256, "CAMEL-SSF");
	if (!msg)
		return;
	va_start(ap, fmt);
	n = vsnprintf((char *)msg->tail, msgb_tailroom(msg), fmt, ap);
	va_end(ap);
	if (n <= 0 || n >= msgb_tailroom(msg)) {
		msgb_free(msg);
		return;
	}
	msgb_put(msg, n);
	osmo_stream_cli_send(g.cli, msg);
}

static struct gsm_trans *find_ref(uint32_t ref)
{
	struct gsm_trans *trans;

	if (!ref)
		return NULL;
	llist_for_each_entry(trans, &g.net->trans_list, entry) {
		if (trans->type == TRANS_CC && trans->camel.ref == ref && !trans->freeing)
			return trans;
	}
	return NULL;
}

static bool in_scope(const char *imsi)
{
	unsigned int i;

	for (i = 0; i < g.n_prefix; i++) {
		if (!strncmp(imsi, g.prefix[i], strlen(g.prefix[i])))
			return true;
	}
	return false;
}

bool msc_camel_hold(struct gsm_trans *trans)
{
	const struct gsm_mncc *setup = &trans->cc.msg;
	const struct osmo_cell_global_id *cgi;
	const char *called = setup->called.number;
	uint8_t sai[7];
	unsigned int i;

	if (trans->camel.state == MSC_CAMEL_ASKING)
		return true;
	if (trans->camel.state != MSC_CAMEL_NONE || !g.ip || !trans->vsub)
		return false;
	if (setup->msg_type != MNCC_SETUP_IND || setup->emergency || !called[0]
	    || strspn(called, "0123456789*#abcABC") != strlen(called)
	    || !in_scope(trans->vsub->imsi))
		return false;
	for (i = 0; i < ARRAY_SIZE(free_numbers); i++) {
		if (!strcmp(called, free_numbers[i]))
			return false;
	}

	if (!++g.ref)
		g.ref = 1;
	trans->camel.ref = g.ref;
	trans->camel.state = MSC_CAMEL_ASKING;
	osmo_timer_setup(&trans->camel.timer, hold_expired, trans);
	g.st.asked++;

	if (!g.up) {
		/* Decide from the main loop: our caller still uses trans. */
		osmo_timer_schedule(&trans->camel.timer, 0, 0);
		return true;
	}

	cgi = &trans->vsub->cgi;
	osmo_plmn_to_bcd(sai, &cgi->lai.plmn);
	osmo_store16be(cgi->lai.lac, &sai[3]);
	osmo_store16be(cgi->cell_identity, &sai[5]);
	LOG_TRANS(trans, LOGL_INFO, "CAMEL: call held, asking the gsmSSF (ref %" PRIu32 ")\n", g.ref);
	osmo_timer_schedule(&trans->camel.timer, HOLD_S, 0);
	tx("START %" PRIu32 " %s %s %d %s %s\n", g.ref, trans->vsub->imsi,
	   trans->vsub->msisdn[0] ? trans->vsub->msisdn : "-", setup->called.type == 1, called,
	   cgi->lai.plmn.mcc ? osmo_hexdump_nospc(sai, sizeof(sai)) : "-");
	return true;
}

static void decide(struct gsm_trans *trans, bool allow, bool controlled, int cause)
{
	osmo_timer_del(&trans->camel.timer);
	if (allow) {
		g.st.allowed++;
		trans->camel.state = controlled ? MSC_CAMEL_CONTROLLED : MSC_CAMEL_GO;
		LOG_TRANS(trans, LOGL_INFO, "CAMEL: call may proceed%s\n", controlled ? ", under control" : "");
		gsm48_cc_camel_go(trans);
	} else {
		g.st.refused++;
		trans->camel.state = MSC_CAMEL_DONE;
		LOG_TRANS(trans, LOGL_NOTICE, "CAMEL: call refused, cause %d\n", cause);
		gsm48_cc_camel_release(trans, cause);
	}
}

static void hold_expired(void *data)
{
	struct gsm_trans *trans = data;

	if (trans->camel.state != MSC_CAMEL_ASKING)
		return;
	LOG_TRANS(trans, LOGL_ERROR, "CAMEL: %s, fallback: %s\n",
		  g.up ? "no decision from the gsmSSF" : "no connection to the gsmSSF",
		  g.fallback_allow ? "allow" : "refuse");
	if (g.up) {
		g.st.timeout++;
		tx("END %" PRIu32 " %d %d\n", trans->camel.ref, MSC_CAMEL_END_ABANDON, GSM48_CC_CAUSE_NORM_CALL_CLEAR);
	}
	g.st.fallback++;
	decide(trans, g.fallback_allow, false, GSM48_CC_CAUSE_TEMP_FAILURE);
}

void msc_camel_answer(struct gsm_trans *trans)
{
	if (trans->camel.state != MSC_CAMEL_CONTROLLED || trans->camel.answered)
		return;
	trans->camel.answered = true;
	tx("ANSWER %" PRIu32 "\n", trans->camel.ref);
}

void msc_camel_end(struct gsm_trans *trans, bool by_ms, int cause)
{
	enum msc_camel_state was = trans->camel.state;
	enum msc_camel_end how;

	osmo_timer_del(&trans->camel.timer);
	if (was != MSC_CAMEL_ASKING && was != MSC_CAMEL_CONTROLLED)
		return;
	trans->camel.state = MSC_CAMEL_DONE;
	if (trans->camel.answered)
		how = by_ms ? MSC_CAMEL_END_CALLER : MSC_CAMEL_END_CALLED;
	else if (by_ms)
		how = MSC_CAMEL_END_ABANDON;
	else if (cause == GSM48_CC_CAUSE_USER_BUSY)
		how = MSC_CAMEL_END_BUSY;
	else if (cause == GSM48_CC_CAUSE_USER_NOTRESPOND || cause == GSM48_CC_CAUSE_USER_ALERTING_NA)
		how = MSC_CAMEL_END_NO_ANSWER;
	else
		how = MSC_CAMEL_END_ROUTE_FAILURE;
	tx("END %" PRIu32 " %d %d\n", trans->camel.ref, how, cause > 0 ? cause : GSM48_CC_CAUSE_NORM_CALL_CLEAR);
}

/* ---- connection ---- */

static void rx_line(char *line)
{
	struct gsm_trans *trans;
	uint32_t ref;
	int a, b, n = 0;
	char number[sizeof(trans->cc.msg.called.number)];

	if (!strcmp(line, "PONG")) {
		g.pings = 0;
		return;
	}
	if (sscanf(line, "CONTINUE %" SCNu32 " %d%n", &ref, &a, &n) == 2 && !line[n]) {
		trans = find_ref(ref);
		if (trans && trans->camel.state == MSC_CAMEL_ASKING)
			decide(trans, true, a != 0, 0);
		return;
	}
	n = 0;
	if (sscanf(line, "CONNECT %" SCNu32 " %d %d %32[0-9*#abc]%n", &ref, &a, &b, number, &n) == 4 && !line[n]) {
		trans = find_ref(ref);
		if (trans && trans->camel.state == MSC_CAMEL_ASKING) {
			LOG_TRANS(trans, LOGL_NOTICE, "CAMEL: call redirected by the home network\n");
			OSMO_STRLCPY_ARRAY(trans->cc.msg.called.number, number);
			trans->cc.msg.called.type = b ? 1 : 0;
			trans->cc.msg.called.plan = 1;
			decide(trans, true, a != 0, 0);
		}
		return;
	}
	n = 0;
	if (sscanf(line, "RELEASE %" SCNu32 " %d%n", &ref, &a, &n) == 2 && !line[n]) {
		if (a < 1 || a > 127)
			a = GSM48_CC_CAUSE_NORMAL_UNSPEC;
		trans = find_ref(ref);
		if (!trans)
			return;
		if (trans->camel.state == MSC_CAMEL_ASKING) {
			decide(trans, false, false, a);
		} else if (trans->camel.state == MSC_CAMEL_CONTROLLED) {
			g.st.released++;
			trans->camel.state = MSC_CAMEL_DONE;
			LOG_TRANS(trans, LOGL_NOTICE, "CAMEL: call released by the gsmSSF, cause %d\n", a);
			gsm48_cc_camel_release(trans, a);
		}
		return;
	}
	LOGP(DCC, LOGL_ERROR, "CAMEL: gsmSSF sent an unknown line\n");
}

/* The peer closes its dialogues when the connection goes. */
static void link_lost(void)
{
	struct gsm_trans *trans;
	bool again;

	g.rx_len = 0;
	g.pings = 0;
	if (!g.up)
		return;
	g.up = false;
	LOGP(DCC, LOGL_ERROR, "CAMEL: connection to the gsmSSF lost\n");
	/* Releasing may free any number of transactions: start over each time. */
	do {
		again = false;
		llist_for_each_entry(trans, &g.net->trans_list, entry) {
			if (trans->type != TRANS_CC || trans->freeing)
				continue;
			if (trans->camel.state == MSC_CAMEL_ASKING) {
				hold_expired(trans);
				again = true;
				break;
			}
			if (trans->camel.state != MSC_CAMEL_CONTROLLED)
				continue;
			if (g.fallback_allow) {
				trans->camel.state = MSC_CAMEL_GO;
				continue;
			}
			g.st.fallback++;
			trans->camel.state = MSC_CAMEL_DONE;
			gsm48_cc_camel_release(trans, GSM48_CC_CAUSE_TEMP_FAILURE);
			again = true;
			break;
		}
	} while (again);
}

static int connect_cb(struct osmo_stream_cli *cli)
{
	LOGP(DCC, LOGL_NOTICE, "CAMEL: connected to the gsmSSF\n");
	g.up = true;
	g.rx_len = 0;
	g.pings = 0;
	return 0;
}

static int disconnect_cb(struct osmo_stream_cli *cli)
{
	link_lost();
	return 0;
}

static int read_cb(struct osmo_stream_cli *cli, int res, struct msgb *msg)
{
	size_t i;

	if (res <= 0) {
		msgb_free(msg);
		osmo_stream_cli_reconnect(cli);
		return 0;
	}
	for (i = 0; i < msgb_length(msg); i++) {
		char c = msgb_data(msg)[i];
		if (c == '\n') {
			g.rx[g.rx_len] = '\0';
			g.rx_len = 0;
			rx_line(g.rx);
		} else if (g.rx_len < sizeof(g.rx) - 1) {
			g.rx[g.rx_len++] = c;
		}
	}
	msgb_free(msg);
	return 0;
}

static void ping_cb(void *data)
{
	osmo_timer_schedule(&g.ping, PING_S, 0);
	if (!g.up)
		return;
	if (g.pings++ >= DEAD_PINGS) {
		LOGP(DCC, LOGL_ERROR, "CAMEL: gsmSSF does not answer, reconnecting\n");
		link_lost();
		osmo_stream_cli_reconnect(g.cli);
		return;
	}
	tx("PING\n");
}

static void client_stop(void)
{
	osmo_timer_del(&g.ping);
	if (!g.cli)
		return;
	link_lost();
	osmo_stream_cli_destroy(g.cli);
	g.cli = NULL;
}

static int client_start(void)
{
	client_stop();
	g.cli = osmo_stream_cli_create(g.net);
	if (!g.cli)
		return -ENOMEM;
	osmo_stream_cli_set_name(g.cli, "camel-ssf");
	osmo_stream_cli_set_addr(g.cli, g.ip);
	osmo_stream_cli_set_port(g.cli, g.port);
	osmo_stream_cli_set_proto(g.cli, IPPROTO_TCP);
	osmo_stream_cli_set_nodelay(g.cli, true);
	osmo_stream_cli_set_reconnect_timeout(g.cli, RECONNECT_S);
	osmo_stream_cli_set_connect_cb(g.cli, connect_cb);
	osmo_stream_cli_set_disconnect_cb(g.cli, disconnect_cb);
	osmo_stream_cli_set_read_cb2(g.cli, read_cb);
	osmo_timer_setup(&g.ping, ping_cb, NULL);
	osmo_timer_schedule(&g.ping, PING_S, 0);
	return osmo_stream_cli_open(g.cli);
}

int msc_camel_set_remote(struct gsm_network *net, const char *ip, uint16_t port)
{
	if (g.net)
		client_stop();
	TALLOC_FREE(g.ip);
	g.net = net;
	if (!ip)
		return 0;
	g.ip = talloc_strdup(net, ip);
	g.port = port;
	return client_start();
}

int msc_camel_add_prefix(const char *prefix)
{
	unsigned int i;

	if (strspn(prefix, "0123456789") != strlen(prefix) || !prefix[0] || strlen(prefix) >= sizeof(g.prefix[0]))
		return -EINVAL;
	for (i = 0; i < g.n_prefix; i++) {
		if (!strcmp(g.prefix[i], prefix))
			return 0;
	}
	if (g.n_prefix == MAX_PREFIX)
		return -ENOSPC;
	OSMO_STRLCPY_ARRAY(g.prefix[g.n_prefix], prefix);
	g.n_prefix++;
	return 0;
}

void msc_camel_set_fallback(bool allow)
{
	g.fallback_allow = allow;
}

/* ---- VTY ---- */

extern struct gsm_network *gsmnet;

#define CAMEL_STR "CAMEL control of roamers' outgoing calls\n"

DEFUN(cfg_camel_remote, cfg_camel_remote_cmd,
      "camel-ssf remote A.B.C.D <1-65535>",
      CAMEL_STR "Ask this gsmSSF before such a call is set up\n" "IP address\n" "TCP port\n")
{
	if (msc_camel_set_remote(gsmnet, argv[0], atoi(argv[1])) < 0)
		vty_out(vty, "%% Cannot connect now, will retry%s", VTY_NEWLINE);
	return CMD_SUCCESS;
}

DEFUN(cfg_no_camel_remote, cfg_no_camel_remote_cmd,
      "no camel-ssf remote",
      NO_STR CAMEL_STR "Stop asking; held calls proceed, running calls go on\n")
{
	bool fallback = g.fallback_allow;

	g.fallback_allow = true;
	msc_camel_set_remote(gsmnet, NULL, 0);
	g.fallback_allow = fallback;
	return CMD_SUCCESS;
}

DEFUN(cfg_camel_imsi, cfg_camel_imsi_cmd,
      "camel-ssf imsi-prefix PREFIX",
      CAMEL_STR "Ask for calls of these subscribers; none by default\n" "Leading digits or a whole IMSI\n")
{
	if (msc_camel_add_prefix(argv[0]) < 0) {
		vty_out(vty, "%% Expected up to 15 digits, at most %d prefixes%s", MAX_PREFIX, VTY_NEWLINE);
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFUN(cfg_no_camel_imsi, cfg_no_camel_imsi_cmd,
      "no camel-ssf imsi-prefix PREFIX",
      NO_STR CAMEL_STR "Stop asking for these subscribers\n" "Prefix as configured\n")
{
	unsigned int i;

	for (i = 0; i < g.n_prefix; i++) {
		if (strcmp(g.prefix[i], argv[0]))
			continue;
		g.n_prefix--;
		memmove(g.prefix[i], g.prefix[g.n_prefix], sizeof(g.prefix[i]));
		return CMD_SUCCESS;
	}
	vty_out(vty, "%% No such prefix%s", VTY_NEWLINE);
	return CMD_WARNING;
}

DEFUN(cfg_camel_fallback, cfg_camel_fallback_cmd,
      "camel-ssf fallback (refuse|allow)",
      CAMEL_STR "When the gsmSSF cannot be asked\n" "Refuse the call (default)\n"
      "Let it through without charging control\n")
{
	g.fallback_allow = !strcmp(argv[0], "allow");
	return CMD_SUCCESS;
}

DEFUN(show_camel, show_camel_cmd,
      "show camel-ssf", SHOW_STR CAMEL_STR)
{
	struct gsm_trans *trans;
	unsigned int held = 0, controlled = 0;

	if (!g.ip) {
		vty_out(vty, "CAMEL control is off%s", VTY_NEWLINE);
		return CMD_SUCCESS;
	}
	llist_for_each_entry(trans, &g.net->trans_list, entry) {
		if (trans->type != TRANS_CC)
			continue;
		held += trans->camel.state == MSC_CAMEL_ASKING;
		controlled += trans->camel.state == MSC_CAMEL_CONTROLLED;
	}
	vty_out(vty, "gsmSSF %s:%u %s, %u IMSI prefixes, fallback %s%s", g.ip, g.port,
		g.up ? "connected" : "NOT CONNECTED", g.n_prefix, g.fallback_allow ? "allow" : "refuse", VTY_NEWLINE);
	vty_out(vty, "Calls now: %u held, %u controlled%s", held, controlled, VTY_NEWLINE);
	vty_out(vty, "Total: %" PRIu64 " asked, %" PRIu64 " allowed, %" PRIu64 " refused, %" PRIu64
		" released, %" PRIu64 " by fallback, %" PRIu64 " timeouts%s",
		g.st.asked, g.st.allowed, g.st.refused, g.st.released, g.st.fallback, g.st.timeout, VTY_NEWLINE);
	return CMD_SUCCESS;
}

void msc_camel_vty_write(struct vty *vty)
{
	unsigned int i;

	for (i = 0; i < g.n_prefix; i++)
		vty_out(vty, " camel-ssf imsi-prefix %s%s", g.prefix[i], VTY_NEWLINE);
	if (g.fallback_allow)
		vty_out(vty, " camel-ssf fallback allow%s", VTY_NEWLINE);
	if (g.ip)
		vty_out(vty, " camel-ssf remote %s %u%s", g.ip, g.port, VTY_NEWLINE);
}

void msc_camel_vty_init(void)
{
	install_element(MSC_NODE, &cfg_camel_remote_cmd);
	install_element(MSC_NODE, &cfg_no_camel_remote_cmd);
	install_element(MSC_NODE, &cfg_camel_imsi_cmd);
	install_element(MSC_NODE, &cfg_no_camel_imsi_cmd);
	install_element(MSC_NODE, &cfg_camel_fallback_cmd);
	install_element_ve(&show_camel_cmd);
}
