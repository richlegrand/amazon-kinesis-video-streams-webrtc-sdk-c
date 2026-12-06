/*******************************************
Connection Listener internal include file
*******************************************/
#ifndef __KINESIS_VIDEO_WEBRTC_CONNECTION_LISTENER__
#define __KINESIS_VIDEO_WEBRTC_CONNECTION_LISTENER__

#pragma once

#ifdef __cplusplus
extern "C" {
#endif

#define CONNECTION_LISTENER_SOCKET_WAIT_FOR_DATA_TIMEOUT     (200 * HUNDREDS_OF_NANOS_IN_A_MILLISECOND)
#define CONNECTION_LISTENER_SHUTDOWN_TIMEOUT                 (1000 * HUNDREDS_OF_NANOS_IN_A_MILLISECOND)
#define CONNECTION_LISTENER_DEFAULT_MAX_LISTENING_CONNECTION 64
#define CONNECTION_LISTENER_KICK_SOCKET_LISTEN               0
#define CONNECTION_LISTENER_KICK_SOCKET_WRITE                1

/* The receive buffer, one per peer connection. A UDP datagram here is at
 * most a WebRTC packet plus TURN framing, around 1.2 KB; on a TCP or TLS
 * relay socket the buffer also takes decrypted TLS records, up to 16 KB of
 * data each. 16.5 KB covers both. MAX_UDP_PACKET_SIZE (64 KB) cost about
 * 48 KB more per connection, in PSRAM, for packets that never come. */
#ifndef CONNECTION_LISTENER_BUFFER_SIZE
#define CONNECTION_LISTENER_BUFFER_SIZE (16 * 1024 + 512)
#endif

typedef struct {
    volatile ATOMIC_BOOL terminate;
    PSocketConnection sockets[CONNECTION_LISTENER_DEFAULT_MAX_LISTENING_CONNECTION];
    UINT64 socketCount;
    MUTEX lock;
    TID receiveDataRoutine;
    PBYTE pBuffer;
    UINT64 bufferLen;
#if defined(HAVE_SOCKETPAIR)
    INT32 kickSocket[2];
#endif
} ConnectionListener, *PConnectionListener;

/**
 * allocate the ConnectionListener struct
 *
 * @param - PConnectionListener* - IN/OUT - pointer to PConnectionListener being allocated
 *
 * @return - STATUS status of execution
 */
STATUS createConnectionListener(PConnectionListener*);

/**
 * free the ConnectionListener struct and all its resources
 *
 * @param - PConnectionListener* - IN/OUT - pointer to PConnectionListener being freed
 *
 * @return - STATUS status of execution
 */
STATUS freeConnectionListener(PConnectionListener*);

/**
 * add a new PSocketConnection to listen for incoming data
 *
 * @param - PConnectionListener      - IN - the ConnectionListener struct to use
 * @param - PSocketConnection   - IN - new PSocketConnection to listen for incoming data
 *
 * @return - STATUS status of execution
 */
STATUS connectionListenerAddConnection(PConnectionListener, PSocketConnection);

/**
 * remove PSocketConnection from the list to listen for incoming data
 *
 * @param - PConnectionListener      - IN - the ConnectionListener struct to use
 * @param - PSocketConnection   - IN - PSocketConnection to be removed
 *
 * @return - STATUS status of execution
 */
STATUS connectionListenerRemoveConnection(PConnectionListener, PSocketConnection);

/**
 * remove all listening PSocketConnection
 *
 * @param - PConnectionListener      - IN - the ConnectionListener struct to use
 *
 * @return - STATUS status of execution
 */
STATUS connectionListenerRemoveAllConnection(PConnectionListener);

/**
 * Spin off a listener thread that listen for incoming traffic for all PSocketConnection stored in connectionList.
 * Whenever a PSocketConnection receives data, invoke ConnectionDataAvailableFunc passed in.
 *
 * @param - PConnectionListener      - IN - the ConnectionListener struct to use
 *
 * @return - STATUS status of execution
 */
STATUS connectionListenerStart(PConnectionListener);

////////////////////////////////////////////
// internal functionalities
////////////////////////////////////////////
PVOID connectionListenerReceiveDataRoutine(PVOID arg);

#ifdef __cplusplus
}
#endif
#endif /* __KINESIS_VIDEO_WEBRTC_CONNECTION_LISTENER__ */
