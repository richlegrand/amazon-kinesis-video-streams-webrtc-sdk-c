//
// Sctp
//

#ifndef __KINESIS_VIDEO_WEBRTC_CLIENT_SCTP_SCTP__
#define __KINESIS_VIDEO_WEBRTC_CLIENT_SCTP_SCTP__

/* How long sctpSessionWriteMessage will wait for send-buffer space before
 * giving up on a message, and how often it re-checks. The socket is
 * non-blocking; without this the caller has no backpressure signal. */
/* How often usrsctp_handle_timers is driven. usrsctp's own timer thread
 * uses 10ms; anything much coarser delays retransmission. */
#define SCTP_TIMER_INTERVAL_MS       10

/* Send buffer, in bytes.
 *
 * This is the throttle. A producer blocks when it cannot get a contiguous gap
 * here, so the buffer size sets the rate at which the transport will accept
 * work, and that rate is what determines whether the peer's connectivity
 * checks survive.
 *
 * A 256 KB diagnostic confirmed this is doing real work: at that size the
 * producer ran well ahead of the link and connectivity checks degraded badly,
 * two disconnections and several windows with no responses at all.
 *
 * Measured with the camera, whose messages are 8200 bytes through the HTTP
 * bridge:
 *
 *     64 KB -> 354 KB/s, 23 fps, ICE gaps 3.7 to 7.7 s   (too fast)
 *     32 KB -> 220 KB/s, 14 fps, ICE gaps at the peer's own cadence
 *     48 KB -> interpolated near 290, which is where the benchmark's rate
 *              sweep put the knee
 *
 * 64 also made the throttle depend on message size -- the benchmark's 16 KB
 * messages self-limited at 284 while the camera's 8 KB ones ran to 354,
 * because a larger message needs a larger gap and so blocks sooner. Smaller
 * buffers narrow that difference.
 *
 * Two floors constrain how far this can go. A
 * message larger than the buffer is refused outright with EMSGSIZE rather than
 * queued, and the largest here is 8200 bytes through the HTTP bridge. And it
 * must exceed the bandwidth-delay product or it caps throughput rather than
 * latency -- roughly 33 KB on a 200 ms path at these rates, so this is at the
 * edge for a remote peer and should be watched there. */
/* This is a latency knob on a fast path and a throughput floor on a slow one,
 * and the two want different values.
 *
 * Swept flat out on a LAN, throughput was flat from 32 KB to 192 KB while cwnd
 * tracked the buffer all the way to 123,660 -- so above the bandwidth-delay
 * product, which is about 4 KB at 15 ms, every extra byte is standing queue.
 * 32 KB is roughly 120 ms of queued video against 48 KB's 180 ms, and measured
 * on the camera it cost no throughput at all.
 *
 * On a relayed cellular path the same buffer is the ceiling instead: srtt is
 * about 170 ms, cwnd sat at 45,000 to 49,859 pressed against 48 KB, and 42 KB
 * in flight is what 247 KB/s required. 32 KB there predicts about 188 KB/s,
 * roughly 16 fps down to 12.
 *
 * 48 KB stayed for a while on that reasoning -- its cost is latency on the
 * fast path while 32 KB's cost is throughput on the slow one, and the slow
 * path has no margin -- with sizing from the measured srtt named as the real
 * answer. Both halves of that turned out to be wrong, and the note below
 * records what replaced them. The measurements above stand; it is the
 * conclusion drawn from them that did not. */
#define SCTP_SESSION_SNDBUF_BYTES    (48 * 1024)
#define SCTP_TIMER_THREAD_STACK_SIZE (8 * 1024)

/* Fixed, after an afternoon of trying to size it from srtt and failing three
 * distinct ways. Recorded because the idea is tempting and each failure was
 * only obvious afterwards.
 *
 * The premise was that throughput equals buffer over srtt, so a full buffer
 * means the buffer is the constraint. That is Little's Law, and when the
 * buffer is full it holds whatever is actually limiting -- srtt simply grows
 * to absorb whatever is added. Grown 49 to 134 KB, srtt went 188 to 438 and
 * throughput moved 25%. A lifted ceiling moves throughput with the buffer;
 * that is what queueing looks like instead.
 *
 * Sizing from srtt is circular, because a bigger buffer queues more and the
 * formula reads its own queue as permission to grow again. Sizing from the
 * minimum srtt breaks that loop but not the problem: the minimum is only
 * honest while nothing is queued, and on a saturated link it drifted 63 ms to
 * 308 in 47 seconds, taking the buffer to its ceiling.
 *
 * The third failure is the one that killed it. When the access point signal
 * fell 8 dB, retransmit timeouts drove cwnd to a single MTU -- and srtt rose
 * with them, so the tuner grew the buffer 65 KB to 115 KB while the window
 * was 4,848 bytes, ending at 160 KB behind a 1,212 byte window with nothing
 * in flight. A buffer larger than the window can drain does not hold frames,
 * it delays them and then loses them. Frame rate went 19 to 7.7.
 *
 * Refusing to grow while cwnd is small was tried and does not work either:
 * the growth happens while the window is still healthy and the collapse comes
 * after, so the rule loses the race. Worse, the extra data in flight on a
 * lossy link plausibly helps cause the collapse it is reacting to.
 *
 * What actually drives the long low-frame-rate stretches is the radio, not
 * this number: rssi steady at -42 for 150 seconds at 18 fps, then -50, and
 * the frame rate follows about 30 seconds later with frame size unchanged.
 * No send buffer addresses that. The tuner was not solving the problem, it
 * was adding a failure mode on top of it.
 *
 * So 48 KB stands on the sweeps above, which are the only measurements here
 * taken against a path that was not moving underneath them. Anything that
 * replaces it wants a controlled comparison, and the health line below is
 * what would make one possible.
 *
 * The real answer to a link that cannot carry what the camera offers is to
 * offer less. That is rate adaptation, and it lives in the camera rather than
 * here. */

/* How often transport health is printed, regardless of anything changing.
   Slow enough not to crowd a long observation, fast enough to resolve a swing
   that takes tens of seconds. */
#define SCTP_SNDBUF_REPORT_INTERVAL_US   (10 * 1000 * 1000)
/* Only used to report the standing queue. */
#define SCTP_SRTT_MIN_WINDOW_US          (30 * 1000 * 1000)

#define SCTP_SEND_BUFFER_RETRY_MS    2

/* How long a send waits for buffer space before giving up on the message.
 *
 * Two answers, because the right one depends on what the channel carries.
 *
 * An ordered channel is carrying a stream -- an HTTP response here -- where
 * dropping a message in the middle truncates it and the receiver has no way
 * to recover. Waiting a long time is the least bad option.
 *
 * An unordered channel is carrying whole units that go stale. A video frame is
 * worthless a few hundred milliseconds late, so waiting seconds for one is
 * incoherent: it neither delivers anything useful nor lets the next frame
 * through. It also blocks every other viewer, since one sender fans a frame
 * out to all of them in turn -- a phone that stopped reading held a second
 * browser at one frame per five seconds for half a minute.
 *
 * Both are measured against the clock. 15 s on the ordered channel rides out
 * a stall of a few seconds: held to 5 s, a 4-5 s stall in which the browser
 * acknowledged nothing dropped a 124-byte frame from the middle of an HTTP
 * reply (2026-10-10). 875 ms on the unordered one is what video was tuned
 * against: a nominal 250 ms counted in 2 ms sleeps, which ran about 3.5 times
 * slower than the clock.
 *
 * Either wait also ends as soon as the session starts closing
 * (SctpSessionCallbacks.pClosing), so a teardown never waits it out. */
#define SCTP_SEND_BUFFER_MAX_WAIT_MS           15000
#define SCTP_SEND_BUFFER_MAX_WAIT_UNORDERED_MS 875

#pragma once

#ifdef __cplusplus
extern "C" {
#endif

// 1200 - 12 (SCTP header Size)
/* Must stay under what one DTLS record can carry, because an SCTP packet
 * has to travel as a single datagram.
 *
 * With the DTLS MTU at 1440, a GCM record spends 13 bytes on the header, 8 on
 * the explicit nonce and 16 on the tag, leaving about 1403. 1360 keeps margin
 * for that arithmetic being slightly off, which matters because getting it
 * wrong fails silently -- see below.
 *
 * Dtls_mbedtls.c sets the DTLS MTU to DEFAULT_MTU_SIZE_BYTES (1200) and
 * then, in dtlsSessionPutApplicationData, splits anything larger than
 * mbedtls_ssl_get_max_out_record_payload() across several records. For
 * AES-GCM that limit is about 1163 -- 1200 less a 13-byte record header,
 * an 8-byte explicit nonce and a 16-byte tag. At 1188 a full-size SCTP
 * packet exceeded it, was split, and both halves were discarded by the
 * peer as malformed, with no error anywhere.
 *
 * Small messages fit in one packet and survived, so this only appeared
 * once a message was large enough for usrsctp to fragment. 1100 leaves
 * room for ciphersuites with more overhead than GCM. */
/* Sized for the worst path, not the best. A relayed cellular connection
 * carries, per packet: 28 bytes of IP and UDP to the relay, up to 36 for a
 * TURN Send indication, and about 29 of DTLS record overhead. At 1360 that
 * totals 1453 and does not fit a 1400 byte cellular MTU -- every full-size
 * packet is lost, cwnd sits at one MTU, and nothing streams while small
 * messages still get through. Path MTU discovery is disabled here, so
 * nothing adapts.
 *
 * 1200 is what libwebrtc uses for SCTP over DTLS, and for the same reason:
 * it clears a 1280 byte path with room for every layer above. It costs
 * about 12% of the payload per packet on a LAN, which is the price of
 * working on every path rather than the fastest one. */
#define SCTP_MTU                         1200

/* Outbound DATA packets remembered for the no-progress report. */
#define SCTP_OUT_RING_SIZE               32

/* How long data may sit unacknowledged before the no-progress report is
 * logged. The decision to close is the caller's (APP_WEBRTC_ACK_DEAD_MS);
 * this only says so early, with the numbers, while the session is still
 * there to describe. */
#define SCTP_NO_PROGRESS_REPORT_MS       5000

/* CONFIG_BITBANG_TEST_WEDGE_AFTER_S: outbound packets above this size are
 * dropped, the shape of the 2026-11-15 stall. */
#define SCTP_TEST_WEDGE_BYTES            600
#define SCTP_ASSOCIATION_DEFAULT_PORT    5000
#define SCTP_DCEP_HEADER_LENGTH          12
#define SCTP_DCEP_LABEL_LEN_OFFSET       8
/* RFC 8832: label length at 8, protocol length at 10, then the label followed
 * by the protocol. The writer set the label and left this zero, which is a
 * valid "no protocol" rather than a malformed message -- so ch.protocol was
 * always empty in the browser and nothing noticed. */
#define SCTP_DCEP_PROTOCOL_LEN_OFFSET    10
#define SCTP_DCEP_LABEL_OFFSET           12
#define SCTP_MAX_ALLOWABLE_PACKET_LENGTH (SCTP_DCEP_HEADER_LENGTH + MAX_DATA_CHANNEL_NAME_LEN + MAX_DATA_CHANNEL_PROTOCOL_LEN + 2)

#define SCTP_SESSION_ACTIVE             0
#define SCTP_SESSION_SHUTDOWN_INITIATED 1
#define SCTP_SESSION_SHUTDOWN_COMPLETED 2

#define DEFAULT_SCTP_SHUTDOWN_TIMEOUT 2 * HUNDREDS_OF_NANOS_IN_A_SECOND

#define DEFAULT_USRSCTP_TEARDOWN_POLLING_INTERVAL (10 * HUNDREDS_OF_NANOS_IN_A_MILLISECOND)

enum { SCTP_PPID_DCEP = 50, SCTP_PPID_STRING = 51, SCTP_PPID_BINARY = 53, SCTP_PPID_STRING_EMPTY = 56, SCTP_PPID_BINARY_EMPTY = 57 };

enum {
    DCEP_DATA_CHANNEL_OPEN = 0x03,
};

typedef enum {
    DCEP_DATA_CHANNEL_RELIABLE_ORDERED = (BYTE) 0x00,
    DCEP_DATA_CHANNEL_RELIABLE_UNORDERED = (BYTE) 0x80,
    DCEP_DATA_CHANNEL_REXMIT = (BYTE) 0x01,
    DCEP_DATA_CHANNEL_TIMED = (BYTE) 0x02
} DATA_CHANNEL_TYPE;

// Callback that is fired when SCTP Association wishes to send packet
typedef VOID (*SctpSessionOutboundPacketFunc)(UINT64, PBYTE, UINT32);

// Callback that is fired when SCTP has a new DataChannel
// Argument is ChannelID and ChannelName + Len
/* customData, streamId, label, labelLen, DCEP channel type, reliability param.
 * The last two carry what the peer asked for so the channel can be sent on
 * the way it was opened, rather than however the session last happened to be
 * configured. */
typedef VOID (*SctpSessionDataChannelOpenFunc)(UINT64, UINT32, PBYTE, UINT32, BYTE, UINT32);

// Callback that is fired when SCTP has a DataChannel Message.
// Argument is ChannelID and Message + Len
typedef VOID (*SctpSessionDataChannelMessageFunc)(UINT64, UINT32, BOOL, PBYTE, UINT32);

typedef struct {
    UINT64 customData;
    SctpSessionOutboundPacketFunc outboundPacketFunc;
    SctpSessionDataChannelOpenFunc dataChannelOpenFunc;
    SctpSessionDataChannelMessageFunc dataChannelMessageFunc;
    /* Not a callback: the owner's closing flag, which outlives this session.
     * Once set, a send stops waiting for buffer space. May be NULL. */
    volatile ATOMIC_BOOL* pClosing;
} SctpSessionCallbacks, *PSctpSessionCallbacks;

typedef struct {
    volatile SIZE_T shutdownStatus;
    struct socket* socket;
    BYTE packet[SCTP_MAX_ALLOWABLE_PACKET_LENGTH];
    UINT32 packetSize;
    SctpSessionCallbacks sctpSessionCallbacks;
    /* When a packet last arrived from the peer, in esp_timer microseconds.
     *
     * A cwnd that collapses to one MTU is a retransmission timeout rather
     * than a fast retransmit: nothing was acknowledged for a whole RTO, which
     * at this srtt is over a second. Two very different things cause that,
     * and this separates them. If packets were still arriving right up to the
     * collapse, the loss is outbound on the path and nothing here can fix it.
     * If the inbound side went quiet first, the fault is on this device --
     * the radio, or whatever is keeping packets from being processed -- and
     * the timeout is self-inflicted. */
    volatile INT64 lastInboundUs;
    /* The send buffer in force, and when it was last reconsidered. */
    UINT32 sndBufBytes;

    INT64 lastReportUs;
    /* Smallest srtt seen recently, reported so the standing queue is visible
       as srtt minus this. Not used to size anything: the minimum is only
       honest while nothing is queued, and on a saturated link it drifts --
       measured going 63 ms to 308 in 47 seconds. It is a readout, not an
       input. */
    UINT32 srttMinCurMs;
    UINT32 srttMinPrevMs;
    INT64 srttWindowStartUs;

    /* Whether the peer is acknowledging what we send, read off the packets
     * themselves (sctpTrackOutbound, sctpTrackInbound): the highest DATA TSN
     * sent, the peer's cumulative TSN ack, and when that last moved.
     *
     * lastInboundUs cannot tell this. On 2026-11-15 an S3-EYE session sat for
     * hours with 22 chunks unacknowledged and the send buffer full, while the
     * browser's own small requests, its SACKs and its heartbeats kept
     * arriving: inbound was never quiet, so everything that judged the peer
     * by it kept the session, and usrsctp's error count reset on every
     * heartbeat ack, so it never aborted either. "Is anything I sent getting
     * through" is the question, and only the cumulative ack answers it.
     *
     * 32-bit fields, each written by one side (outbound under the association
     * lock, inbound on connListener) and read anywhere; a stale read costs a
     * millisecond of accuracy, not correctness. Times are esp_timer ms. */
    volatile UINT32 ackSentHigh;
    volatile UINT32 ackCum;
    volatile UINT32 ackProgressMs;
    volatile BOOL ackSeen;

    /* The last outbound packets that carried DATA, for the stall report: the
     * size of the packet holding the first unacknowledged TSN, and whether it
     * has been retransmitted, says whether only large packets are being lost.
     * Diagnostic, written without a lock. */
    struct {
        UINT32 tsnFirst;
        UINT32 tsnLast;
        UINT16 len;
        UINT8 retrans;
    } outRing[SCTP_OUT_RING_SIZE];
    volatile UINT32 outRingNext;
    UINT32 stallReportedMs;

    INT64 createdUs;
} SctpSession, *PSctpSession;

STATUS initSctpSession();
VOID deinitSctpSession();
STATUS createSctpSession(PSctpSessionCallbacks, PSctpSession*);
STATUS freeSctpSession(PSctpSession*);
STATUS putSctpPacket(PSctpSession, PBYTE, UINT32);
STATUS sctpSessionGetStats(PSctpSession, PUINT32, PUINT32, PUINT32, PUINT32, PUINT32);
STATUS sctpSessionGetLink(PSctpSession, PUINT32, PUINT32, PUINT32, PUINT32, PUINT32);
STATUS sctpSessionWriteMessage(PSctpSession, UINT32, BOOL, PBYTE, UINT32, PRtcDataChannelInit);
STATUS sctpSessionSetSendBuffer(PSctpSession, INT32);
STATUS sctpSessionWriteDcep(PSctpSession, UINT32, PCHAR, UINT32, PRtcDataChannelInit);

// Callbacks used by usrsctp
INT32 onSctpOutboundPacket(PVOID, PVOID, ULONG, UINT8, UINT8);
INT32 onSctpInboundPacket(struct socket*, union sctp_sockstore, PVOID, ULONG, struct sctp_rcvinfo, INT32, PVOID);

#ifdef __cplusplus
}
#endif
#endif //__KINESIS_VIDEO_WEBRTC_CLIENT_SCTP_SCTP__
