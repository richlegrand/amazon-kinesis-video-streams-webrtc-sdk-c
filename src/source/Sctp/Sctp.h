//
// Sctp
//

#ifndef __KINESIS_VIDEO_WEBRTC_CLIENT_SCTP_SCTP__
#define __KINESIS_VIDEO_WEBRTC_CLIENT_SCTP_SCTP__

/* How often usrsctp_handle_timers is driven. usrsctp's own timer thread
 * uses 10ms; anything much coarser delays retransmission. */
#define SCTP_TIMER_INTERVAL_MS       10

/* Send buffer, in bytes, and the producer's throttle: a send blocks until the
 * buffer has room for the whole message, so this sets how far a producer can
 * run ahead of the link.
 *
 * On a LAN anything above the bandwidth-delay product is standing queue, and
 * throughput was flat from 32 KB to 192 KB. On a relayed cellular path (srtt
 * about 170 ms) the buffer is the ceiling, and 48 KB carried about 250 KB/s
 * where 32 KB would carry about 190. 48 KB trades some latency on the fast
 * path for throughput on the slow one. It must also exceed the largest
 * message, since usrsctp refuses a message bigger than the buffer outright.
 *
 * Sizing it from the measured srtt was tried and does not work: srtt grows
 * with the queue the buffer itself creates. */
#define SCTP_SESSION_SNDBUF_BYTES    (48 * 1024)
#define SCTP_TIMER_THREAD_STACK_SIZE (8 * 1024)

/* How often the debug-level transport health line is printed. */
#define SCTP_HEALTH_REPORT_INTERVAL_US (10 * 1000 * 1000)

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
 * reply. 875 ms on the unordered one is what video was tuned against.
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
/* The path MTU handed to usrsctp, which adds its 12-byte common header to it.
 * An SCTP packet must travel as one DTLS record in one datagram: a record
 * split across two is discarded by the peer with no error anywhere. 1200 is
 * what libwebrtc uses for SCTP over DTLS. It fits a DTLS record
 * (Dtls_mbedtls.c, DTLS_MTU_SIZE_BYTES) and leaves room for DTLS, TURN, UDP
 * and IP overhead on a path well under 1500, such as a relayed cellular link.
 * Path MTU discovery is off, so nothing adapts if this is too big. */
#define SCTP_MTU                         1200

/* Outbound DATA packets remembered for the no-progress report. */
#define SCTP_OUT_RING_SIZE               32

/* How long data may sit unacknowledged before the no-progress report is
 * logged. The decision to close is the caller's (APP_WEBRTC_ACK_DEAD_MS);
 * this only says so early, with the numbers, while the session is still
 * there to describe. */
#define SCTP_NO_PROGRESS_REPORT_MS       5000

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

/* Safety net for freeSctpSession's wait on usrsctp's free callback, which
 * normally arrives inside usrsctp_close or within a few kill-timer runs (tens
 * of ms). Expiring means usrsctp still holds the endpoint; the session is then
 * leaked and logged, not freed. */
#define SCTP_ENDPOINT_FREE_TIMEOUT (5 * HUNDREDS_OF_NANOS_IN_A_SECOND)

/* Safety net for freeSctpSession's wait on the address-change walk its
 * deregister starts, which normally ends within a timer run or two. */
#define SCTP_ADDRESS_WORK_TIMEOUT (5 * HUNDREDS_OF_NANOS_IN_A_SECOND)

/* How long deinitSctpSession keeps driving timers for endpoints and address
 * work to drain before giving up with a log. */
#define SCTP_DEINIT_DRAIN_TIMEOUT (5 * HUNDREDS_OF_NANOS_IN_A_SECOND)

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
    /* usrsctp_set_free_callback is registered, and its callback has run
     * (written under gSctpEventLock in Sctp.c). */
    BOOL freeCallbackSet;
    BOOL endpointFreed;
    /* freeSctpSession has counted this endpoint in gSctpClosingEndpoints. */
    BOOL closeStarted;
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
    /* When the debug-level health line was last printed. */
    INT64 lastReportUs;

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
} SctpSession, *PSctpSession;

STATUS initSctpSession();
VOID deinitSctpSession();
STATUS createSctpSession(PSctpSessionCallbacks, PSctpSession*);
STATUS freeSctpSession(PSctpSession*);
STATUS putSctpPacket(PSctpSession, PBYTE, UINT32);
STATUS sctpSessionGetLink(PSctpSession, PUINT32, PUINT32, PUINT32, PUINT32, PUINT32);
STATUS sctpSessionWriteMessage(PSctpSession, UINT32, BOOL, PBYTE, UINT32, PRtcDataChannelInit);
STATUS sctpSessionWriteDcep(PSctpSession, UINT32, PCHAR, UINT32, PRtcDataChannelInit);

// Callbacks used by usrsctp
INT32 onSctpOutboundPacket(PVOID, PVOID, ULONG, UINT8, UINT8);
INT32 onSctpInboundPacket(struct socket*, union sctp_sockstore, PVOID, ULONG, struct sctp_rcvinfo, INT32, PVOID);

#ifdef __cplusplus
}
#endif
#endif //__KINESIS_VIDEO_WEBRTC_CLIENT_SCTP_SCTP__
