#define LOG_CLASS "SCTP"
#include "esp_timer.h"
#include "../Include_i.h"
#include "esp_log.h"

/* -- acknowledgement progress (Sctp.h, ackSentHigh) ------------------------
 *
 * Read from the packets, not asked of usrsctp: SCTP_STATUS gives the count of
 * unacknowledged chunks but not whether it is the same chunks as a minute
 * ago, and that is the difference between a slow link and a dead one. An
 * SCTP packet is a 12-byte common header and then chunks of {type, flags,
 * length}, each padded to 4 bytes. DATA (0) and I-DATA (64) carry the TSN at
 * offset 4; SACK (3) and NR-SACK (16) carry the cumulative TSN ack there. */

#define SCTP_CHUNK_DATA    0
#define SCTP_CHUNK_SACK    3
#define SCTP_CHUNK_NR_SACK 16
#define SCTP_CHUNK_IDATA   64
#define TSN_GT(a, b)       ((INT32) ((UINT32) (a) - (UINT32) (b)) > 0)

static UINT32 nowMs(VOID)
{
    return (UINT32) (esp_timer_get_time() / 1000);
}

static VOID sctpTrackOutbound(PSctpSession s, const BYTE* b, UINT32 n)
{
    UINT32 o = 12, first = 0, last = 0;
    BOOL any = FALSE, retrans = FALSE;

    while (o + 8 <= n) {
        UINT8 type = b[o];
        UINT32 len = ((UINT32) b[o + 2] << 8) | b[o + 3];
        if (len < 4) {
            break;
        }
        if ((type == SCTP_CHUNK_DATA || type == SCTP_CHUNK_IDATA) && len >= 8) {
            UINT32 tsn = ((UINT32) b[o + 4] << 24) | ((UINT32) b[o + 5] << 16) | ((UINT32) b[o + 6] << 8) | b[o + 7];
            if (!any) {
                first = tsn;
            }
            last = tsn;
            any = TRUE;
            if (!s->ackSeen) {
                s->ackCum = tsn - 1;
                s->ackSentHigh = tsn - 1;
                s->ackProgressMs = nowMs();
                s->ackSeen = TRUE;
            }
            if (TSN_GT(tsn, s->ackSentHigh)) {
                /* Nothing was outstanding, so the wait for an ack starts
                 * now, not when the last one came: an idle minute is not a
                 * minute without progress. */
                if (!TSN_GT(s->ackSentHigh, s->ackCum)) {
                    s->ackProgressMs = nowMs();
                }
                s->ackSentHigh = tsn;
            } else {
                retrans = TRUE;
            }
        }
        o += (len + 3) & ~3u;
    }
    if (any) {
        UINT32 i = s->outRingNext % SCTP_OUT_RING_SIZE;
        s->outRing[i].tsnFirst = first;
        s->outRing[i].tsnLast = last;
        s->outRing[i].len = (UINT16) (n > 0xffff ? 0xffff : n);
        s->outRing[i].retrans = retrans ? 1 : 0;
        s->outRingNext = i + 1;
    }
}

static VOID sctpTrackInbound(PSctpSession s, const BYTE* b, UINT32 n)
{
    UINT32 o = 12;

    while (o + 8 <= n) {
        UINT8 type = b[o];
        UINT32 len = ((UINT32) b[o + 2] << 8) | b[o + 3];
        if (len < 4) {
            break;
        }
        if ((type == SCTP_CHUNK_SACK || type == SCTP_CHUNK_NR_SACK) && len >= 8 && s->ackSeen) {
            UINT32 cum = ((UINT32) b[o + 4] << 24) | ((UINT32) b[o + 5] << 16) | ((UINT32) b[o + 6] << 8) | b[o + 7];
            if (TSN_GT(cum, s->ackCum) && !TSN_GT(cum, s->ackSentHigh)) {
                s->ackCum = cum;
                s->ackProgressMs = nowMs();
            }
        }
        o += (len + 3) & ~3u;
    }
}

/* How long data has waited with the cumulative ack not moving; 0 when
 * nothing is outstanding. */
static UINT32 sctpAckWaitMs(PSctpSession s)
{
    if (!s->ackSeen || !TSN_GT(s->ackSentHigh, s->ackCum)) {
        return 0;
    }
    /* The send and receive paths update these without a lock, so a SACK can
     * move ackProgressMs past the moment read here. Read it before the
     * clock, and count a progress time in the future as no wait at all,
     * rather than letting it wrap to 49 days. */
    UINT32 at = s->ackProgressMs;
    INT32 wait = (INT32) (nowMs() - at);
    return wait > 0 ? (UINT32) wait : 0;
}

/* The packet holding the first unacknowledged TSN, from the recent ones. */
static VOID sctpFirstUnacked(PSctpSession s, PUINT32 pLen, PBOOL pRetrans)
{
    UINT32 want = s->ackCum + 1;
    *pLen = 0;
    *pRetrans = FALSE;
    for (UINT32 i = 0; i < SCTP_OUT_RING_SIZE; i++) {
        if (s->outRing[i].len != 0 && !TSN_GT(s->outRing[i].tsnFirst, want) &&
            !TSN_GT(want, s->outRing[i].tsnLast)) {
            *pLen = s->outRing[i].len;
            *pRetrans = *pRetrans || s->outRing[i].retrans;
        }
    }
}

/* Retransmissions since boot, from usrsctp's counters. They are the stack's,
 * not this association's, which with one viewer is the same thing. */
static VOID sctpRetransCounts(PUINT32 pT3, PUINT32 pChunks, PUINT32 pFast)
{
    struct sctpstat st;
    MEMSET(&st, 0, SIZEOF(st));
    usrsctp_get_stat(&st);
    *pT3 = st.sctps_timodata;
    *pChunks = st.sctps_sendretransdata;
    *pFast = st.sctps_sendfastretrans;
}

/* Said once per stall, while the session is still there to describe: how
 * long, how much, the first missing packet's size, and whether anything is
 * still arriving. Called from the paths that read the link. */
static VOID sctpReportNoProgress(PSctpSession s)
{
    UINT32 wait = sctpAckWaitMs(s);
    if (wait < SCTP_NO_PROGRESS_REPORT_MS) {
        if (wait == 0) {
            s->stallReportedMs = 0;
        }
        return;
    }
    if (s->stallReportedMs == s->ackProgressMs) {
        return;
    }
    s->stallReportedMs = s->ackProgressMs;

    UINT32 len, t3, chunks, fast;
    BOOL retrans;
    sctpFirstUnacked(s, &len, &retrans);
    sctpRetransCounts(&t3, &chunks, &fast);
    ESP_LOGW("sctp", "no ack progress for %u ms: %u TSNs outstanding, first unacked in a %u-byte packet%s"
             " | last inbound %lld ms ago | since boot: %u T3 timeouts, %u chunks retransmitted, %u fast",
             (unsigned) wait, (unsigned) (s->ackSentHigh - s->ackCum), (unsigned) len,
             retrans ? " (retransmitted)" : (len == 0 ? " (not in the last 32)" : ""),
             (long long) ((esp_timer_get_time() - s->lastInboundUs) / 1000),
             (unsigned) t3, (unsigned) chunks, (unsigned) fast);
}

STATUS initSctpAddrConn(PSctpSession pSctpSession, struct sockaddr_conn* sconn)
{
    ENTERS();
    STATUS retStatus = STATUS_SUCCESS;

    sconn->sconn_family = AF_CONN;
    putInt16((PINT16) &sconn->sconn_port, SCTP_ASSOCIATION_DEFAULT_PORT);
    sconn->sconn_addr = pSctpSession;

    LEAVES();
    return retStatus;
}

STATUS configureSctpSocket(struct socket* socket)
{
    ENTERS();
    STATUS retStatus = STATUS_SUCCESS;
    struct linger linger_opt;
    struct sctp_event event;
    UINT32 i;
    UINT32 valueOn = 1;
    UINT16 event_types[] = {SCTP_ASSOC_CHANGE,   SCTP_PEER_ADDR_CHANGE,      SCTP_REMOTE_ERROR,
                            SCTP_SHUTDOWN_EVENT, SCTP_ADAPTATION_INDICATION, SCTP_PARTIAL_DELIVERY_EVENT};

    CHK(usrsctp_set_non_blocking(socket, 1) == 0, STATUS_SCTP_SESSION_SETUP_FAILED);

    // onSctpOutboundPacket must not be called after close
    linger_opt.l_onoff = 1;
    linger_opt.l_linger = 0;
    CHK(usrsctp_setsockopt(socket, SOL_SOCKET, SO_LINGER, &linger_opt, SIZEOF(linger_opt)) == 0, STATUS_SCTP_SESSION_SETUP_FAILED);

    // packets are generally sent as soon as possible and no unnecessary
    // delays are introduced, at the cost of more packets in the network.
    CHK(usrsctp_setsockopt(socket, IPPROTO_SCTP, SCTP_NODELAY, &valueOn, SIZEOF(valueOn)) == 0, STATUS_SCTP_SESSION_SETUP_FAILED);

    /* Set the path MTU on the endpoint, before there is an association, with
     * path MTU discovery off. sctp_init_asoc copies it into the association's
     * default_mtu, and the peer address added at connect starts at SCTP_MTU
     * plus the SCTP header (sctp_add_remote_addr), so the association's
     * smallest_mtu is SCTP_MTU from the first packet. createSctpSession
     * also sets it after connect, as upstream does; with this in place that
     * call is redundant, and kept as upstream has it. */
    {
        struct sctp_paddrparams mtuParams;
        MEMSET(&mtuParams, 0x00, SIZEOF(mtuParams));
        mtuParams.spp_assoc_id = SCTP_FUTURE_ASSOC;
        mtuParams.spp_flags = SPP_PMTUD_DISABLE;
        mtuParams.spp_pathmtu = SCTP_MTU;
        CHK(usrsctp_setsockopt(socket, IPPROTO_SCTP, SCTP_PEER_ADDR_PARAMS, &mtuParams, SIZEOF(mtuParams)) == 0,
            STATUS_SCTP_SESSION_SETUP_FAILED);
    }

    /* usrsctp defaults this to SB_MAX, 256 KB, which is a desktop number: at
     * this link's rate that is most of a second of video queued ahead of the
     * wire. See SCTP_SESSION_SNDBUF_BYTES. */
    {
        INT32 sndBuf = SCTP_SESSION_SNDBUF_BYTES;
        if (usrsctp_setsockopt(socket, SOL_SOCKET, SO_SNDBUF, &sndBuf, SIZEOF(sndBuf)) != 0) {
            DLOGW("could not set SO_SNDBUF");
        }
    }

    MEMSET(&event, 0, SIZEOF(event));
    event.se_assoc_id = SCTP_FUTURE_ASSOC;
    event.se_on = 1;
    for (i = 0; i < (UINT32) (SIZEOF(event_types) / SIZEOF(UINT16)); i++) {
        event.se_type = event_types[i];
        CHK(usrsctp_setsockopt(socket, IPPROTO_SCTP, SCTP_EVENT, &event, SIZEOF(struct sctp_event)) == 0, STATUS_SCTP_SESSION_SETUP_FAILED);
    }

    struct sctp_initmsg initmsg;
    MEMSET(&initmsg, 0, SIZEOF(struct sctp_initmsg));
    initmsg.sinit_num_ostreams = 300;
    initmsg.sinit_max_instreams = 300;
    CHK(usrsctp_setsockopt(socket, IPPROTO_SCTP, SCTP_INITMSG, &initmsg, SIZEOF(struct sctp_initmsg)) == 0, STATUS_SCTP_SESSION_SETUP_FAILED);

CleanUp:
    LEAVES();
    return retStatus;
}

/* usrsctp_init_nothreads suppresses usrsctp's own timer thread, and in that
 * mode the application has to drive usrsctp_handle_timers itself. Nothing
 * did, so the association ran with no timers at all: no T3-rtx, no delayed
 * SACK, no heartbeats.
 *
 * With no retransmission a lost packet is lost for good. A message that
 * fits in one SCTP packet survives that -- it either arrives or the peer
 * asks again -- which is why small messages looked fine. A message large
 * enough to fragment needs every fragment, so a single loss stalls that
 * stream permanently while every send still reports success and the
 * association still looks healthy.
 *
 * SCTP_TIMER_INTERVAL_MS is the granularity usrsctp's timers are quantised
 * to; 10ms matches what its own timer thread uses. */
static volatile BOOL gSctpTimerRunning = FALSE;
static TID gSctpTimerTid = INVALID_TID_VALUE;

/* Signals from usrsctp, for the waits in freeSctpSession and
 * deinitSctpSession. onSctpEndpointFreed and onSctpAddressWorkDone bump
 * gSctpEventGen under gSctpEventLock and broadcast gSctpEventCvar; a waiter
 * rechecks its condition on every bump (sctpWaitFor).
 *
 * They are created once and never freed: a callback can still be returning
 * from MUTEX_UNLOCK after its waiter has moved on, so no point is safe to
 * free them, and one mutex and cvar for the process cost nothing.
 *
 * gSctpTeardownLock serializes freeSctpSession from shutdown through the end
 * of the address-change walk its deregister starts, so one session's endpoint
 * is never freed while another's walk is on the endpoint list. */
static MUTEX gSctpEventLock = INVALID_MUTEX_VALUE;
static CVAR gSctpEventCvar = INVALID_CVAR_VALUE;
static UINT64 gSctpEventGen = 0;
/* Endpoints with a free callback registered that has not run yet. */
static UINT32 gSctpLiveEndpoints = 0;
/* Of those, endpoints already closed: a free is outstanding. Nonzero after
 * freeSctpSession's wait means some earlier session's free outlived its
 * safety net and will finish later, on a kill timer, outside
 * gSctpTeardownLock. */
static UINT32 gSctpClosingEndpoints = 0;
static MUTEX gSctpTeardownLock = INVALID_MUTEX_VALUE;
/* usrsctp is initialized. Stays set when deinitSctpSession gives up with
 * endpoints still held, so a later initSctpSession does not re-run
 * usrsctp_init over them. */
static BOOL gUsrsctpUp = FALSE;
static BOOL gSctpDeregisterSkipLogged = FALSE;

/* defaultCreateMutex hands back one of these shared globals when it cannot
 * allocate (kvs_utils mutex.c). Two of the locks here sharing one
 * non-reentrant mutex would deadlock, so initSctpSession refuses them. */
extern pthread_mutex_t globalKvsReentrantMutex;
extern pthread_mutex_t globalKvsNonReentrantMutex;

static PVOID sctpTimerRoutine(PVOID arg)
{
    UNUSED_PARAM(arg);
    while (gSctpTimerRunning) {
        THREAD_SLEEP(SCTP_TIMER_INTERVAL_MS * HUNDREDS_OF_NANOS_IN_A_MILLISECOND);
        usrsctp_handle_timers(SCTP_TIMER_INTERVAL_MS);
    }
    return NULL;
}

static VOID sctpSignalEvent(VOID)
{
    MUTEX_LOCK(gSctpEventLock);
    gSctpEventGen++;
    CVAR_BROADCAST(gSctpEventCvar);
    MUTEX_UNLOCK(gSctpEventLock);
}

/* usrsctp's free callback (usrsctp_set_free_callback), run once at the end of
 * sctp_inpcb_free: inside usrsctp_close when nothing held the endpoint, or
 * later on the timer thread when a kill timer finished a deferred free. The
 * flag is written under gSctpEventLock, so the waiter in freeSctpSession can
 * only see it, and free the session, after this has let go of the lock;
 * after that only the global lock and cvar are touched. */
static VOID onSctpEndpointFreed(PVOID arg)
{
    PSctpSession pSctpSession = (PSctpSession) arg;

    MUTEX_LOCK(gSctpEventLock);
    pSctpSession->endpointFreed = TRUE;
    gSctpLiveEndpoints--;
    if (pSctpSession->closeStarted) {
        gSctpClosingEndpoints--;
    }
    gSctpEventGen++;
    CVAR_BROADCAST(gSctpEventCvar);
    MUTEX_UNLOCK(gSctpEventLock);
}

/* usrsctp's address-work callback (usrsctp_set_address_work_callback): an
 * address-change iterator has left the endpoint list. */
static VOID onSctpAddressWorkDone(VOID)
{
    sctpSignalEvent();
}

static BOOL sctpEndpointFreed(PVOID arg)
{
    BOOL freed;

    MUTEX_LOCK(gSctpEventLock);
    freed = ((PSctpSession) arg)->endpointFreed;
    MUTEX_UNLOCK(gSctpEventLock);
    return freed;
}

static BOOL sctpAddressWorkDone(PVOID arg)
{
    UNUSED_PARAM(arg);
    return usrsctp_address_work_pending() == 0;
}

static BOOL sctpIsSharedMutex(MUTEX mutex)
{
    return mutex == POINTER_TO_HANDLE(&globalKvsReentrantMutex) || mutex == POINTER_TO_HANDLE(&globalKvsNonReentrantMutex);
}

static BOOL sctpNoLiveEndpoints(PVOID arg)
{
    BOOL none;

    UNUSED_PARAM(arg);
    MUTEX_LOCK(gSctpEventLock);
    none = (gSctpLiveEndpoints == 0);
    MUTEX_UNLOCK(gSctpEventLock);
    return none;
}

/* Blocks until done(arg) holds, woken by the callbacks above; timeout is only
 * a safety net. done runs without gSctpEventLock held, since it may call into
 * usrsctp and the callbacks can run under usrsctp's locks. The generation is
 * read before done, so a callback that lands between the check and the wait
 * is not missed.
 *
 * The deadline is on esp_timer, which is monotonic; GETTIME is the wall clock
 * and an SNTP step would move it. CVAR_WAIT is given what remains as a
 * duration (ESP-IDF's timedwait turns it back into ticks at once), so a step
 * can only matter in the instant between the two. */
static BOOL sctpWaitFor(BOOL (*done)(PVOID), PVOID arg, UINT64 timeout)
{
    INT64 deadlineUs = esp_timer_get_time() + (INT64) (timeout / HUNDREDS_OF_NANOS_IN_A_MICROSECOND), nowUs;
    UINT64 gen;
    BOOL moved;

    for (;;) {
        MUTEX_LOCK(gSctpEventLock);
        gen = gSctpEventGen;
        MUTEX_UNLOCK(gSctpEventLock);
        if (done(arg)) {
            return TRUE;
        }
        MUTEX_LOCK(gSctpEventLock);
        while (gen == gSctpEventGen && (nowUs = esp_timer_get_time()) < deadlineUs) {
            CVAR_WAIT(gSctpEventCvar, gSctpEventLock, (UINT64) (deadlineUs - nowUs) * HUNDREDS_OF_NANOS_IN_A_MICROSECOND);
        }
        moved = (gen != gSctpEventGen);
        MUTEX_UNLOCK(gSctpEventLock);
        if (!moved) {
            return done(arg);
        }
    }
}

STATUS initSctpSession()
{
    STATUS retStatus = STATUS_SUCCESS;

    if (!IS_VALID_MUTEX_VALUE(gSctpEventLock)) {
        gSctpEventLock = MUTEX_CREATE(FALSE);
        if (sctpIsSharedMutex(gSctpEventLock)) {
            gSctpEventLock = INVALID_MUTEX_VALUE;
        }
        CHK(IS_VALID_MUTEX_VALUE(gSctpEventLock), STATUS_NOT_ENOUGH_MEMORY);
    }
    if (!IS_VALID_CVAR_VALUE(gSctpEventCvar)) {
        gSctpEventCvar = CVAR_CREATE();
        CHK(IS_VALID_CVAR_VALUE(gSctpEventCvar), STATUS_INVALID_OPERATION);
    }
    if (!IS_VALID_MUTEX_VALUE(gSctpTeardownLock)) {
        gSctpTeardownLock = MUTEX_CREATE(FALSE);
        if (sctpIsSharedMutex(gSctpTeardownLock)) {
            gSctpTeardownLock = INVALID_MUTEX_VALUE;
        }
        CHK(IS_VALID_MUTEX_VALUE(gSctpTeardownLock), STATUS_NOT_ENOUGH_MEMORY);
    }

    if (gUsrsctpUp) {
        DLOGW("usrsctp still initialized from before (deinit left endpoints held); restarting only the timer thread");
    } else {
        usrsctp_init_nothreads(0, (int (*)(void *, void *, size_t, uint8_t, uint8_t))(void*)onSctpOutboundPacket, NULL);
        usrsctp_set_address_work_callback(onSctpAddressWorkDone);

        // Disable Explicit Congestion Notification
        usrsctp_sysctl_set_sctp_ecn_enable(0);
        gUsrsctpUp = TRUE;
    }

    gSctpTimerRunning = TRUE;
    if (STATUS_FAILED(THREAD_CREATE_EX_EXT(&gSctpTimerTid, "sctpTimer", SCTP_TIMER_THREAD_STACK_SIZE, TRUE, sctpTimerRoutine, NULL))) {
        DLOGE("failed to start the sctp timer thread; retransmission will not happen, and a session whose endpoint usrsctp cannot free at "
              "close will be leaked");
        gSctpTimerRunning = FALSE;
        gSctpTimerTid = INVALID_TID_VALUE;
    }

CleanUp:
    return retStatus;
}

VOID deinitSctpSession()
{
    INT64 deadlineUs;
    UINT32 live;

    /* Keep driving timers until every endpoint is freed and no address walk
     * is running: a deferred free only completes on a kill timer, and the
     * address walk only starts from the ADDR_WQ timer. */
    if (gSctpTimerRunning) {
        if (!sctpWaitFor(sctpNoLiveEndpoints, NULL, SCTP_DEINIT_DRAIN_TIMEOUT)) {
            DLOGE("deinit: SCTP endpoints still held by usrsctp after the drain timeout");
        }
        if (!sctpWaitFor(sctpAddressWorkDone, NULL, SCTP_DEINIT_DRAIN_TIMEOUT)) {
            DLOGE("deinit: usrsctp address-change work still pending after the drain timeout");
        }
    }

    /* Stop driving timers before usrsctp_finish, or the timer thread walks
     * structures it is freeing. */
    if (gSctpTimerRunning) {
        gSctpTimerRunning = FALSE;
        if (IS_VALID_TID_VALUE(gSctpTimerTid)) {
            THREAD_JOIN(gSctpTimerTid, NULL);
            gSctpTimerTid = INVALID_TID_VALUE;
        }
    }

    /* usrsctp_finish refuses while any endpoint exists, and with the timers
     * stopped a held endpoint never goes, so leave usrsctp up rather than
     * spin. */
    MUTEX_LOCK(gSctpEventLock);
    live = gSctpLiveEndpoints;
    MUTEX_UNLOCK(gSctpEventLock);
    if (live != 0) {
        DLOGE("deinit: %u SCTP endpoints never freed; usrsctp left initialized", live);
        return;
    }

    /* With no endpoint left, usrsctp_finish fails only on a contended lock,
     * so this retries briefly. */
    deadlineUs = esp_timer_get_time() + (INT64) (SCTP_DEINIT_DRAIN_TIMEOUT / HUNDREDS_OF_NANOS_IN_A_MICROSECOND);
    while (usrsctp_finish() != 0) {
        if (esp_timer_get_time() >= deadlineUs) {
            DLOGE("deinit: usrsctp_finish still refusing after the drain timeout; usrsctp left initialized");
            return;
        }
        THREAD_SLEEP(DEFAULT_USRSCTP_TEARDOWN_POLLING_INTERVAL);
    }
    gUsrsctpUp = FALSE;
}

STATUS createSctpSession(PSctpSessionCallbacks pSctpSessionCallbacks, PSctpSession* ppSctpSession)
{
    ENTERS();
    STATUS retStatus = STATUS_SUCCESS;
    PSctpSession pSctpSession = NULL;
    struct sockaddr_conn localConn, remoteConn;
    struct sctp_paddrparams params;
    INT32 connectStatus = 0;

    CHK(ppSctpSession != NULL && pSctpSessionCallbacks != NULL, STATUS_NULL_ARG);

    pSctpSession = (PSctpSession) MEMCALLOC(1, SIZEOF(SctpSession));
    CHK(pSctpSession != NULL, STATUS_NOT_ENOUGH_MEMORY);

    MEMSET(&params, 0x00, SIZEOF(struct sctp_paddrparams));
    MEMSET(&localConn, 0x00, SIZEOF(struct sockaddr_conn));
    MEMSET(&remoteConn, 0x00, SIZEOF(struct sockaddr_conn));

    ATOMIC_STORE(&pSctpSession->shutdownStatus, SCTP_SESSION_ACTIVE);
    pSctpSession->sctpSessionCallbacks = *pSctpSessionCallbacks;

    CHK_STATUS(initSctpAddrConn(pSctpSession, &localConn));
    CHK_STATUS(initSctpAddrConn(pSctpSession, &remoteConn));

    CHK((pSctpSession->socket = usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP, (int (*)(struct socket *, union sctp_sockstore, void *, size_t, struct sctp_rcvinfo, int, void *))(void*)onSctpInboundPacket, NULL, 0, pSctpSession)) != NULL,
        STATUS_SCTP_SESSION_SETUP_FAILED);
    /* Before anything else can fail, so freeSctpSession always has the
     * signal to wait for once the socket exists. */
    CHK(usrsctp_set_free_callback(pSctpSession->socket, onSctpEndpointFreed, pSctpSession) == 1, STATUS_SCTP_SESSION_SETUP_FAILED);
    pSctpSession->freeCallbackSet = TRUE;
    MUTEX_LOCK(gSctpEventLock);
    gSctpLiveEndpoints++;
    MUTEX_UNLOCK(gSctpEventLock);
    /* A plain registration queues no address-change work and starts no walk
     * (sctp_add_addr_to_vrf with dynamic_add 0), so it needs no
     * serialization with teardown. */
    usrsctp_register_address(pSctpSession);
    CHK_STATUS(configureSctpSocket(pSctpSession->socket));

    CHK(usrsctp_bind(pSctpSession->socket, (struct sockaddr*) &localConn, SIZEOF(localConn)) == 0, STATUS_SCTP_SESSION_SETUP_FAILED);

    connectStatus = usrsctp_connect(pSctpSession->socket, (struct sockaddr*) &remoteConn, SIZEOF(remoteConn));
    CHK(connectStatus >= 0 || errno == EINPROGRESS, STATUS_SCTP_SESSION_SETUP_FAILED);

    memcpy(&params.spp_address, &remoteConn, SIZEOF(remoteConn));
    params.spp_flags = SPP_PMTUD_DISABLE;
    params.spp_pathmtu = SCTP_MTU;
    CHK(usrsctp_setsockopt(pSctpSession->socket, IPPROTO_SCTP, SCTP_PEER_ADDR_PARAMS, &params, SIZEOF(params)) == 0,
        STATUS_SCTP_SESSION_SETUP_FAILED);

CleanUp:
    if (STATUS_FAILED(retStatus)) {
        freeSctpSession(&pSctpSession);
    }

    *ppSctpSession = pSctpSession;

    LEAVES();
    return retStatus;
}

STATUS freeSctpSession(PSctpSession* ppSctpSession)
{
    ENTERS();
    STATUS retStatus = STATUS_SUCCESS;
    PSctpSession pSctpSession;
    BOOL teardownLocked = FALSE;
    UINT32 closing;

    CHK(ppSctpSession != NULL, STATUS_NULL_ARG);

    pSctpSession = *ppSctpSession;

    CHK(pSctpSession != NULL, retStatus);

    /* handle issue mentioned here: https://github.com/sctplab/usrsctp/issues/147
     * the change in shutdownStatus will trigger onSctpOutboundPacket to return -1 */
    ATOMIC_STORE(&pSctpSession->shutdownStatus, SCTP_SESSION_SHUTDOWN_INITIATED);

    /* One teardown at a time, from close until this session's address walk is
     * over (see gSctpTeardownLock). */
    MUTEX_LOCK(gSctpTeardownLock);
    teardownLocked = TRUE;

    if (pSctpSession->socket != NULL) {
        /* Counted before close, since the free callback can run inside it. */
        if (pSctpSession->freeCallbackSet) {
            MUTEX_LOCK(gSctpEventLock);
            pSctpSession->closeStarted = TRUE;
            gSctpClosingEndpoints++;
            MUTEX_UNLOCK(gSctpEventLock);
        }
        usrsctp_set_ulpinfo(pSctpSession->socket, NULL);
        usrsctp_shutdown(pSctpSession->socket, SHUT_RDWR);
        usrsctp_close(pSctpSession->socket);
        pSctpSession->socket = NULL;

        /* Wait for usrsctp to say it is done with this session: the free
         * callback runs at the end of sctp_inpcb_free, after every association
         * is freed and no reference or kill timer is left, so from then on
         * nothing in usrsctp holds this session's pointer, as ulp_info or as
         * an association's AF_CONN address, and neither onSctpOutboundPacket
         * nor onSctpInboundPacket can be called with it. Usually that is
         * inside usrsctp_close above (SO_LINGER is zero, so close aborts), and
         * the flag is already set. When something still held the endpoint, it
         * comes a few timer runs later from usrsctp's kill timers.
         *
         * This replaces upstream's wait of up to 2 s for onSctpOutboundPacket
         * to see a packet after shutdown. A packet seen says nothing about
         * deferred frees, and when the association was already gone, as after
         * a browser's ABORT, no packet ever came, so teardown took the full
         * 2 s.
         *
         * If usrsctp does not confirm the free, it may still reach this
         * session, so it is leaked, address registration included, rather
         * than freed. */
        if (!pSctpSession->freeCallbackSet) {
            DLOGE("SCTP session closed with no free callback registered; leaking it, %u bytes, as usrsctp may still reach it",
                  (UINT32) SIZEOF(SctpSession));
            *ppSctpSession = NULL;
            CHK(FALSE, STATUS_INVALID_OPERATION);
        }
        if (!gSctpTimerRunning) {
            /* A deferred free completes only on a kill timer, so with no timer
             * thread it never will: no point waiting. */
            if (!sctpEndpointFreed(pSctpSession)) {
                DLOGE("SCTP endpoint not freed at close and the sctp timer thread is not running, so it never will be; leaking the "
                      "session, %u bytes",
                      (UINT32) SIZEOF(SctpSession));
                *ppSctpSession = NULL;
                CHK(FALSE, STATUS_INVALID_OPERATION);
            }
        } else if (!sctpWaitFor(sctpEndpointFreed, pSctpSession, SCTP_ENDPOINT_FREE_TIMEOUT)) {
            DLOGE("SCTP endpoint not freed by usrsctp within SCTP_ENDPOINT_FREE_TIMEOUT of close; leaking the session, %u bytes, "
                  "rather than freeing memory usrsctp may still reach",
                  (UINT32) SIZEOF(SctpSession));
            *ppSctpSession = NULL;
            CHK(FALSE, STATUS_OPERATION_TIMED_OUT);
        }
    }

    /* The address last, after the endpoint is freed, the order libwebrtc
     * uses (SctpTransport::CloseSctpSocket).
     * Deregistering queues address-change work, and the ADDR_WQ timer then
     * starts usrsctp's iterator thread walking every endpoint. A walk that
     * overlapped an endpoint being freed unlocked a lock in freed memory:
     * core 0 spinning in sctp_iterator_work until the interrupt watchdog reset
     * the device, seen on an ESP32-S3 when one of two viewers went quiet and
     * its session was closed (2026-12-13). This session's endpoint is already
     * gone, and gSctpTeardownLock is held until the walk is over, so no other
     * session's close can overlap it either.
     *
     * No walk to wait for when the address was never registered (setup
     * failed first), or when there is no timer thread to start one; then
     * usrsctp_address_work_pending stays set, but nothing walks. A walk that
     * outlives SCTP_ADDRESS_WORK_TIMEOUT does not reach this session (it only
     * uses the address as a key), so the session is still freed. */
    MUTEX_LOCK(gSctpEventLock);
    closing = gSctpClosingEndpoints;
    MUTEX_UNLOCK(gSctpEventLock);
    if (closing != 0) {
        /* An earlier session's endpoint is still being freed, outside this
         * lock, so a walk started now could overlap that free. Leave the
         * address registered instead: a small entry in usrsctp's address
         * table, keyed by a pointer nothing will dereference. */
        if (!gSctpDeregisterSkipLogged) {
            DLOGE("%u SCTP endpoints still awaiting usrsctp's free; leaving SCTP addresses registered while any is outstanding "
                  "(logged once)",
                  closing);
            gSctpDeregisterSkipLogged = TRUE;
        }
    } else {
        usrsctp_deregister_address(pSctpSession);
        if (gSctpTimerRunning && !sctpWaitFor(sctpAddressWorkDone, NULL, SCTP_ADDRESS_WORK_TIMEOUT)) {
            DLOGE("usrsctp address-change walk not finished within SCTP_ADDRESS_WORK_TIMEOUT of deregistering; the next SCTP "
                  "teardown may overlap it");
        }
    }

    SAFE_MEMFREE(*ppSctpSession);

    *ppSctpSession = NULL;

CleanUp:
    if (teardownLocked) {
        MUTEX_UNLOCK(gSctpTeardownLock);
    }

    LEAVES();
    return retStatus;
}

/* The association's SCTP_STATUS: the peer's receive window, unacknowledged
 * chunks, and the primary path's srtt, cwnd and MTU. rwnd at zero means the
 * peer is not draining; rwnd open with unacked high means data is not getting
 * through. cwnd pinned at the send buffer means the buffer is the ceiling,
 * and throughput is then buffer over srtt. */
static STATUS sctpSessionGetStatus(PSctpSession pSctpSession, PUINT32 pRwnd, PUINT32 pUnacked,
                                   PUINT32 pSrttMs, PUINT32 pCwnd, PUINT32 pMtu)
{
    STATUS retStatus = STATUS_SUCCESS;
    struct sctp_status status;
    socklen_t len = SIZEOF(status);

    CHK(pSctpSession != NULL, STATUS_NULL_ARG);
    MEMSET(&status, 0, SIZEOF(status));
    CHK(usrsctp_getsockopt(pSctpSession->socket, IPPROTO_SCTP, SCTP_STATUS, &status, &len) == 0,
        STATUS_INTERNAL_ERROR);

    if (pRwnd != NULL) {
        *pRwnd = status.sstat_rwnd;
    }
    if (pUnacked != NULL) {
        *pUnacked = status.sstat_unackdata;
    }
    if (pSrttMs != NULL) {
        *pSrttMs = status.sstat_primary.spinfo_srtt;
    }
    if (pCwnd != NULL) {
        *pCwnd = status.sstat_primary.spinfo_cwnd;
    }
    if (pMtu != NULL) {
        *pMtu = status.sstat_primary.spinfo_mtu;
    }

CleanUp:
    return retStatus;
}

/* What a sender needs to pace itself, the way bufferedAmount does in a
 * browser: how much of the send buffer is in use, how big it is, how much the
 * peer will take, and how long since it last said anything.
 *
 * Buffered is everything the association holds for sending, unsent and
 * unacknowledged together -- what counts against SO_SNDBUF. A producer of
 * whole frames checks it before starting one, so it does not start a frame
 * the buffer has no room to finish.
 *
 * Quiet is the other half of telling a slow viewer from a gone one. A viewer
 * still in slow start acknowledges steadily while no whole frame gets through;
 * one that has gone says nothing at all. */
#ifndef SCTP_GET_SNDBUF_USE
/* The stack has it (netinet/sctp.h, netinet/sctp_uio.h) and usrsctp.h, the
 * header a user of the library gets, leaves it out. Same value and layout. */
#define SCTP_GET_SNDBUF_USE 0x00001101
struct sctp_sockstat {
    sctp_assoc_t ss_assoc_id;
    uint32_t ss_total_sndbuf;
    uint32_t ss_total_recv_buf;
};
#endif

STATUS sctpSessionGetLink(PSctpSession pSctpSession, PUINT32 pBuffered, PUINT32 pSndBuf,
                          PUINT32 pRwnd, PUINT32 pQuietMs, PUINT32 pAckWaitMs)
{
    STATUS retStatus = STATUS_SUCCESS;
    struct sctp_sockstat ss;
    socklen_t len;

    CHK(pSctpSession != NULL && pBuffered != NULL && pSndBuf != NULL && pRwnd != NULL &&
            pQuietMs != NULL, STATUS_NULL_ARG);

    MEMSET(&ss, 0, SIZEOF(ss));
    len = SIZEOF(ss);
    CHK(usrsctp_getsockopt(pSctpSession->socket, IPPROTO_SCTP, SCTP_GET_SNDBUF_USE, &ss, &len) == 0,
        STATUS_INTERNAL_ERROR);
    CHK_STATUS(sctpSessionGetStatus(pSctpSession, pRwnd, NULL, NULL, NULL, NULL));

    *pBuffered = ss.ss_total_sndbuf;
    *pSndBuf = SCTP_SESSION_SNDBUF_BYTES;
    *pQuietMs = (UINT32) ((esp_timer_get_time() - pSctpSession->lastInboundUs) / 1000);
    if (pAckWaitMs != NULL) {
        *pAckWaitMs = sctpAckWaitMs(pSctpSession);
    }
    sctpReportNoProgress(pSctpSession);

CleanUp:
    return retStatus;
}

/* Transport health on a timer rather than only on failure, so a slow
 * stretch can be compared against a healthy one. Debug level, and compiled
 * out unless the build keeps debug logging (CONFIG_LOG_MAXIMUM_LEVEL 4 or
 * more). Not LOG_LOCAL_LEVEL >= ESP_LOG_DEBUG: ESP_LOG_DEBUG is an enum, which
 * the preprocessor reads as 0, so that test was always true. */
static VOID sctpSessionReportHealth(PSctpSession pSctpSession)
{
#if CONFIG_LOG_MAXIMUM_LEVEL >= 4
    INT64 now;
    UINT32 rwnd = 0, unacked = 0, srtt = 0, cwnd = 0, mtu = 0, t3, chunks, fast;

    now = esp_timer_get_time();
    if (now - pSctpSession->lastReportUs < SCTP_HEALTH_REPORT_INTERVAL_US) {
        return;
    }
    pSctpSession->lastReportUs = now;

    if (STATUS_FAILED(sctpSessionGetStatus(pSctpSession, &rwnd, &unacked, &srtt, &cwnd, &mtu)) || srtt == 0) {
        return;
    }

    sctpRetransCounts(&t3, &chunks, &fast);
    ESP_LOGD("sctp", "health: srtt %u ms, cwnd %u, buf %u, inflight %u, rwnd %u, ack wait %u ms"
             " | retrans: %u T3, %u chunks, %u fast",
             (unsigned) srtt, (unsigned) cwnd, (unsigned) SCTP_SESSION_SNDBUF_BYTES,
             (unsigned) (unacked * (mtu != 0 ? mtu : SCTP_MTU)), (unsigned) rwnd,
             (unsigned) sctpAckWaitMs(pSctpSession), (unsigned) t3, (unsigned) chunks,
             (unsigned) fast);
#else
    UNUSED_PARAM(pSctpSession);
#endif
}

STATUS sctpSessionWriteMessage(PSctpSession pSctpSession, UINT32 streamId, BOOL isBinary, PBYTE pMessage, UINT32 pMessageLen,
                               PRtcDataChannelInit pRtcDataChannelInit)
{
    ENTERS();
    STATUS retStatus = STATUS_SUCCESS;
    /* Local, not session state. It is filled here and consumed by
     * usrsctp_sendv a few lines down, so it never outlives the call --
     * while sharing it on the session let two senders overwrite each
     * other's stream id and payload type. Roughly forty bytes. */
    struct sctp_sendv_spa spa;

    CHK(pSctpSession != NULL && pMessage != NULL, STATUS_NULL_ARG);

    MEMSET(&spa, 0x00, SIZEOF(spa));

    spa.sendv_flags |= SCTP_SEND_SNDINFO_VALID;
    spa.sendv_sndinfo.snd_sid = streamId;

    /* Ordering and reliability come from the channel being written, not from
     * pSctpSession->packet. That buffer holds the last DCEP OPEN this session
     * built, so reading it here gave every channel the flags of whichever one
     * was opened most recently -- correct only while there is exactly one. */
    if (pRtcDataChannelInit != NULL) {
        if (!pRtcDataChannelInit->ordered) {
            spa.sendv_sndinfo.snd_flags |= SCTP_UNORDERED;
        }
        if (pRtcDataChannelInit->maxRetransmits.isNull == FALSE) {
            spa.sendv_flags |= SCTP_SEND_PRINFO_VALID;
            spa.sendv_prinfo.pr_policy = SCTP_PR_SCTP_RTX;
            spa.sendv_prinfo.pr_value = pRtcDataChannelInit->maxRetransmits.value;
        } else if (pRtcDataChannelInit->maxPacketLifeTime.isNull == FALSE) {
            spa.sendv_flags |= SCTP_SEND_PRINFO_VALID;
            spa.sendv_prinfo.pr_policy = SCTP_PR_SCTP_TTL;
            spa.sendv_prinfo.pr_value = pRtcDataChannelInit->maxPacketLifeTime.value;
        }
    }

    putInt32((PINT32) &spa.sendv_sndinfo.snd_ppid, isBinary ? SCTP_PPID_BINARY : SCTP_PPID_STRING);

    sctpSessionReportHealth(pSctpSession);

    /* The socket is non-blocking, so a full send buffer comes back as
     * EWOULDBLOCK rather than as a wait. Returning an error there gives the
     * caller no way to tell "try again in a moment" from "this failed", and
     * a caller streaming a large response has no other backpressure signal
     * at all -- so it keeps writing, the buffer never drains, and delivery
     * stops with every send still reporting success.
     *
     * Wait for space instead, bounded so a dead association cannot park the
     * caller forever. This is the equivalent of gating on bufferedAmount,
     * which is what the browser-side APIs expose and this one does not. */
    {
        INT32 sent;
        UINT32 waitedMs = 0;
        /* Derived from the channel, not fixed: see SCTP_SEND_BUFFER_MAX_WAIT_MS. */
        BOOL unordered = (pRtcDataChannelInit != NULL && !pRtcDataChannelInit->ordered);
        UINT32 maxWaitMs = unordered ? SCTP_SEND_BUFFER_MAX_WAIT_UNORDERED_MS
                                     : SCTP_SEND_BUFFER_MAX_WAIT_MS;
        volatile ATOMIC_BOOL* pClosing = pSctpSession->sctpSessionCallbacks.pClosing;
        INT64 startUs = esp_timer_get_time();
        for (;;) {
            sent = usrsctp_sendv(pSctpSession->socket, pMessage, pMessageLen, NULL, 0, &spa,
                                 SIZEOF(spa), SCTP_SENDV_SPA, 0);
            if (sent > 0) {
                break;
            }
            if (errno != EWOULDBLOCK && errno != EAGAIN) {
                break;
            }
            /* A teardown is waiting on this send (app_webrtc's inflight_drain);
             * a message for a closing session is not worth holding it up. */
            if (pClosing != NULL && ATOMIC_LOAD_BOOL(pClosing)) {
                DLOGD("sctp send abandoned: session closing");
                break;
            }
            waitedMs = (UINT32) ((esp_timer_get_time() - startUs) / 1000);
            if (waitedMs >= maxWaitMs) {
                UINT32 rwnd = 0, unacked = 0, srtt = 0, cwnd = 0, mtu = 0;
                sctpSessionGetStatus(pSctpSession, &rwnd, &unacked, &srtt, &cwnd, &mtu);
                /* ESP_LOGW, not DLOGW: the KVS logger's level is set from
                 * app_webrtc's config and swallows this exactly when it
                 * matters most.
                 *
                 * srtt and cwnd say which limit is binding. A wide-open rwnd
                 * with cwnd pinned at SCTP_SESSION_SNDBUF_BYTES is the buffer
                 * being the ceiling, and then the throughput on offer is just
                 * buffer over srtt -- there is nothing wrong upstream and
                 * sending less is the only thing that helps. */
                INT64 quietMs = (esp_timer_get_time() - pSctpSession->lastInboundUs) / 1000;
                ESP_LOGW("sctp", "send buffer still full after %u ms, dropping %u bytes"
                         " (buf %u, peer rwnd %u, unacked %u chunks, srtt %u ms, cwnd %u,"
                         " mtu %u, last inbound %lld ms ago, ack wait %u ms)",
                         (unsigned) waitedMs, (unsigned) pMessageLen,
                         (unsigned) SCTP_SESSION_SNDBUF_BYTES,
                         (unsigned) rwnd, (unsigned) unacked,
                         (unsigned) srtt, (unsigned) cwnd, (unsigned) mtu,
                         (long long) quietMs, (unsigned) sctpAckWaitMs(pSctpSession));
                sctpReportNoProgress(pSctpSession);
                break;
            }
            THREAD_SLEEP(SCTP_SEND_BUFFER_RETRY_MS * HUNDREDS_OF_NANOS_IN_A_MILLISECOND);
        }
        if (waitedMs > 0 && sent > 0) {
            DLOGD("sctp send waited %u ms for buffer space", waitedMs);
        }
        CHK(sent > 0, STATUS_INTERNAL_ERROR);
    }

CleanUp:
    LEAVES();
    return retStatus;
}

// https://tools.ietf.org/html/draft-ietf-rtcweb-data-protocol-09#section-5.1
//      0                   1                   2                   3
//      0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//     |  Message Type |  Channel Type |            Priority           |
//     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//     |                    Reliability Parameter                      |
//     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//     |         Label Length          |       Protocol Length         |
//     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//     \                                                               /
//     |                             Label                             |
//     /                                                               /
//     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//     \                                                               /
//     |                            Protocol                           |
//     /                                                               /
//     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
STATUS sctpSessionWriteDcep(PSctpSession pSctpSession, UINT32 streamId, PCHAR pChannelName, UINT32 pChannelNameLen,
                            PRtcDataChannelInit pRtcDataChannelInit)
{
    ENTERS();
    STATUS retStatus = STATUS_SUCCESS;
    struct sctp_sendv_spa spa;

    CHK(pSctpSession != NULL && pChannelName != NULL, STATUS_NULL_ARG);

    MEMSET(&spa, 0x00, SIZEOF(spa));
    MEMSET(pSctpSession->packet, 0x00, SIZEOF(pSctpSession->packet));

    /* The sub-protocol names what the channel carries, which the receiver
     * needs before the first message rather than after -- a decoder has to be
     * chosen, and sniffing the payload cannot do it. The packet buffer was
     * always sized for it; only the writer was missing. */
    UINT32 protocolLen = 0;
    if (pRtcDataChannelInit != NULL) {
        protocolLen = (UINT32) STRNLEN(pRtcDataChannelInit->protocol, MAX_DATA_CHANNEL_PROTOCOL_LEN);
    }
    pSctpSession->packetSize = SCTP_DCEP_HEADER_LENGTH + pChannelNameLen + protocolLen;
    /* Setting the fields of DATA_CHANNEL_OPEN message */

    pSctpSession->packet[0] = DCEP_DATA_CHANNEL_OPEN; // message type

    // Set Channel type based on supplied parameters
    pSctpSession->packet[1] = DCEP_DATA_CHANNEL_RELIABLE_ORDERED;

    //   Set channel type and reliability parameters based on input
    //   SCTP allows fine tuning the channel robustness:
    //      1. Ordering: The data packets can be sent out in an ordered/unordered fashion
    //      2. Reliability: This determines how the retransmission of packets is handled.
    //   There are 2 parameters that can be fine tuned to achieve this:
    //      a. Number of retransmits
    //      b. Packet lifetime
    //   Default values for the parameters is 0. This falls back to reliable channel

    if (!pRtcDataChannelInit->ordered) {
        pSctpSession->packet[1] |= DCEP_DATA_CHANNEL_RELIABLE_UNORDERED;
    }
    if (pRtcDataChannelInit->maxRetransmits.isNull == FALSE) {
        pSctpSession->packet[1] |= DCEP_DATA_CHANNEL_REXMIT;
        putUnalignedInt32BigEndian(pSctpSession->packet + SIZEOF(UINT32), pRtcDataChannelInit->maxRetransmits.value);
    } else if (pRtcDataChannelInit->maxPacketLifeTime.isNull == FALSE) {
        pSctpSession->packet[1] |= DCEP_DATA_CHANNEL_TIMED;
        putUnalignedInt32BigEndian(pSctpSession->packet + SIZEOF(UINT32), pRtcDataChannelInit->maxPacketLifeTime.value);
    }

    putUnalignedInt16BigEndian(pSctpSession->packet + SCTP_DCEP_LABEL_LEN_OFFSET, pChannelNameLen);
    putUnalignedInt16BigEndian(pSctpSession->packet + SCTP_DCEP_PROTOCOL_LEN_OFFSET, protocolLen);
    MEMCPY(pSctpSession->packet + SCTP_DCEP_LABEL_OFFSET, pChannelName, pChannelNameLen);
    if (protocolLen > 0) {
        MEMCPY(pSctpSession->packet + SCTP_DCEP_LABEL_OFFSET + pChannelNameLen, pRtcDataChannelInit->protocol, protocolLen);
    }
    spa.sendv_flags |= SCTP_SEND_SNDINFO_VALID;
    spa.sendv_sndinfo.snd_sid = streamId;

    putInt32((PINT32) &spa.sendv_sndinfo.snd_ppid, SCTP_PPID_DCEP);
    CHK(usrsctp_sendv(pSctpSession->socket, pSctpSession->packet, pSctpSession->packetSize, NULL, 0, &spa, SIZEOF(spa),
                      SCTP_SENDV_SPA, 0) > 0,
        STATUS_INTERNAL_ERROR);
CleanUp:

    LEAVES();
    return retStatus;
}

INT32 onSctpOutboundPacket(PVOID addr, PVOID data, ULONG length, UINT8 tos, UINT8 set_df)
{
    UNUSED_PARAM(tos);
    UNUSED_PARAM(set_df);

    PSctpSession pSctpSession = (PSctpSession) addr;

    if (pSctpSession == NULL || ATOMIC_LOAD(&pSctpSession->shutdownStatus) == SCTP_SESSION_SHUTDOWN_INITIATED ||
        pSctpSession->sctpSessionCallbacks.outboundPacketFunc == NULL) {
        if (pSctpSession != NULL) {
            ATOMIC_STORE(&pSctpSession->shutdownStatus, SCTP_SESSION_SHUTDOWN_COMPLETED);
        }
        return -1;
    }

    sctpTrackOutbound(pSctpSession, (const BYTE*) data, (UINT32) length);

    pSctpSession->sctpSessionCallbacks.outboundPacketFunc(pSctpSession->sctpSessionCallbacks.customData, data, length);

    return 0;
}

STATUS putSctpPacket(PSctpSession pSctpSession, PBYTE buf, UINT32 bufLen)
{
    ENTERS();
    STATUS retStatus = STATUS_SUCCESS;

    /* Stamped before the handoff, not after: usrsctp_conninput does the
       association work inline, so timing it afterwards would fold that cost
       into the gap this is meant to measure. */
    if (pSctpSession != NULL) {
        pSctpSession->lastInboundUs = esp_timer_get_time();
        sctpTrackInbound(pSctpSession, buf, bufLen);
    }

    usrsctp_conninput(pSctpSession, buf, bufLen, 0);

    LEAVES();
    return retStatus;
}

STATUS handleDcepPacket(PSctpSession pSctpSession, UINT32 streamId, PBYTE data, SIZE_T length)
{
    ENTERS();
    STATUS retStatus = STATUS_SUCCESS;
    UINT16 labelLength = 0;
    UINT16 protocolLength = 0;

    // Assert that is DCEP of type DataChannelOpen
    CHK(length > SCTP_DCEP_HEADER_LENGTH && data[0] == DCEP_DATA_CHANNEL_OPEN, STATUS_SUCCESS);

    MEMCPY(&labelLength, data + 8, SIZEOF(UINT16));
    MEMCPY(&protocolLength, data + 10, SIZEOF(UINT16));
    putInt16((PINT16) &labelLength, labelLength);
    putInt16((PINT16) &protocolLength, protocolLength);

    CHK((labelLength + protocolLength + SCTP_DCEP_HEADER_LENGTH) >= length, STATUS_SCTP_INVALID_DCEP_PACKET);

    CHK(SCTP_MAX_ALLOWABLE_PACKET_LENGTH >= length, STATUS_SCTP_INVALID_DCEP_PACKET);

    /* data[1] is the DCEP channel type and data[4..7] the reliability
     * parameter. Hand both up so the channel can be sent on the way the peer
     * opened it. */
    pSctpSession->sctpSessionCallbacks.dataChannelOpenFunc(pSctpSession->sctpSessionCallbacks.customData, streamId, data + SCTP_DCEP_HEADER_LENGTH,
                                                           labelLength, data[1], (UINT32) getUnalignedInt32BigEndian((PINT32) (data + SIZEOF(UINT32))));

CleanUp:
    LEAVES();
    return retStatus;
}

INT32 onSctpInboundPacket(struct socket* sock, union sctp_sockstore addr, PVOID data, ULONG length, struct sctp_rcvinfo rcv, INT32 flags,
                          PVOID ulp_info)
{
    UNUSED_PARAM(sock);
    UNUSED_PARAM(addr);
    UNUSED_PARAM(flags);
    STATUS retStatus = STATUS_SUCCESS;
    PSctpSession pSctpSession = (PSctpSession) ulp_info;
    BOOL isBinary = FALSE;

    rcv.rcv_ppid = ntohl(rcv.rcv_ppid);
    switch (rcv.rcv_ppid) {
        case SCTP_PPID_DCEP:
            CHK_STATUS(handleDcepPacket(pSctpSession, rcv.rcv_sid, data, length));
            break;
        case SCTP_PPID_BINARY:
        case SCTP_PPID_BINARY_EMPTY:
            isBinary = TRUE;
            // fallthrough
        case SCTP_PPID_STRING:
        case SCTP_PPID_STRING_EMPTY:
            pSctpSession->sctpSessionCallbacks.dataChannelMessageFunc(pSctpSession->sctpSessionCallbacks.customData, rcv.rcv_sid, isBinary, data,
                                                                      length);
            break;
        default:
            DLOGI("Unhandled PPID on incoming SCTP message %d", rcv.rcv_ppid);
            break;
    }

CleanUp:

    /*
     * IMPORTANT!!! The allocation is done in the sctp library using default allocator
     * so we need to use the default free API.
     */
    if (data != NULL) {
        free(data);
    }
    if (STATUS_FAILED(retStatus)) {
        return -1;
    }
    return 1;
}
