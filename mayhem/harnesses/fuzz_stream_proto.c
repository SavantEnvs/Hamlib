/*
 * Fuzz the client side of the rigctld stream protocol (src/stream_net.c, src/stream_proto.c): the UDP datagrams
 * a netrigctl client receives from rigctld after \stream_subscribe.
 *
 * Entry point: rig_stream_net_process_packet(), which the client's receive thread (rig_stream_net_rx_thread) calls
 * on every datagram. It unpacks the header, checks it against the session, and dispatches the payload to the
 * error-block, write-status, metadata and time-block unpackers and to the seq/loss accounting. The stream and
 * session are set up the way upstream's own packet tests set them up (test/test_netrigctl_stream.c: wb_setup):
 * a bare S16 mono stream with remote stream id 7 and subscribe token 0xABCD1234 (the seeds carry them).
 *
 * Input: byte 0 picks the stream type (RX or TX audio, so WRITE_STATUS frames are accepted or dropped) and
 * whether the session advertised a source id; the rest is a list of datagrams, each a little-endian 16-bit
 * length followed by that many bytes (a short last datagram takes what is left). Datagrams are processed in
 * order on the same session, as the receive thread does. Each datagram's payload (after the 32-byte header)
 * also goes to the five unpackers directly, as they are the protocol's own parsing API (stream_proto.h).
 *
 * State: the stream and session are allocated and initialised per input and destroyed after it; nothing is
 * kept across inputs.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <hamlib/rig.h>

#include "stream.h"
#include "stream_net.h"
#include "stream_proto.h"
#include "stream_ringbuf.h"

extern int LLVMFuzzerInitialize(int *argc, char ***argv);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void) argc;
    (void) argv;
    rig_set_debug(RIG_DEBUG_NONE);
    return 0;
}

static void unpack_all(const unsigned char *pkt, size_t n)
{
    struct rig_stream_packet_header hdr;
    struct rig_stream_metadata meta;
    struct rig_stream_time_anchor t;
    struct rig_stream_write_status st;
    int32_t rig_error;
    uint32_t reason;

    stream_packet_header_unpack(pkt, n, &hdr);

    if (n < RIG_STREAM_HEADER_SIZE) { return; }

    pkt += RIG_STREAM_HEADER_SIZE;
    n -= RIG_STREAM_HEADER_SIZE;
    stream_metadata_unpack(pkt, n, &meta);
    stream_time_block_unpack(pkt, n, &t);
    stream_write_status_unpack(pkt, n, &st);
    stream_error_block_unpack(pkt, n, &rig_error, &reason);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) { return -1; }

    struct rig_stream *s = calloc(1, sizeof(*s));
    struct rig_stream_net_session *sess = calloc(1, sizeof(*sess));

    if (s == NULL || sess == NULL || stream_ringbuf_init(&s->ringbuf, 4096) != 0)
    {
        free(s);
        free(sess);
        return 0;
    }

    /* test/test_netrigctl_stream.c: wb_setup() */
    stream_write_event_init(s);
    s->config.format = RIG_STREAM_FORMAT_PCM_S16;
    s->config.channels = 1;
    s->config.sample_rate = 48000;
    s->frame_bytes = 2;
    s->active = 1;
    s->type = (data[0] & 1) ? RIG_STREAM_TYPE_AUDIO_TX : RIG_STREAM_TYPE_AUDIO_RX;
    sess->remote_stream_id = 7;
    sess->subscribe_token = 0xABCD1234;
    sess->remote_source_id = (data[0] & 2) ? 0x5151 : 0;
    sess->rx_first = 1;
    sess->stream = s;
    s->backend_priv = sess;

    size_t i = 1;

    while (i + 2 <= size)
    {
        size_t len = (size_t) data[i] | ((size_t) data[i + 1] << 8);
        i += 2;

        if (len > size - i) { len = size - i; }

        /* a copy of exactly the datagram's bytes, so ASan sees any read past its end */
        unsigned char *pkt = malloc(len ? len : 1);

        if (pkt == NULL) { break; }

        memcpy(pkt, data + i, len);
        rig_stream_net_process_packet(sess, s, pkt, len);
        unpack_all(pkt, len);
        free(pkt);
        i += len;
    }

    stream_write_event_destroy(s);
    stream_ringbuf_destroy(&s->ringbuf);
    free(sess);
    free(s);
    return 0;
}
