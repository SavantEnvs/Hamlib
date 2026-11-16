/*
 * Fuzz the Icom LAN (UDP) protocol parsers (rigs/icom/network_proto.c): the datagrams an IC-705 / IC-7610 /
 * IC-9700 ... sends to Hamlib's network backend on its control, CI-V and audio ports.
 *
 * Every datagram network_session.c receives goes through icom_network_packet_parse_header() and
 * icom_network_packet_classify() for the socket it arrived on; ping, CI-V, audio, status, login-response and
 * capabilities packets then go to their parser (network_session.c:691, 923, 949, 1134, 1368, 1768, 1970, 2102).
 * The parsers check their own length and take (buf, length, out-struct), so the harness calls them directly.
 *
 * Input: byte 0 picks the receiving socket's role (control / CI-V / audio) for the classifier and which parser
 * runs; the rest is one datagram, copied to a heap buffer of exactly its length so ASan sees reads past it.
 * The parsers are stateless; nothing is kept across inputs.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <hamlib/rig.h>

#include "network_proto.h"

static volatile uint8_t sink;

static void consume(const uint8_t *p, size_t n)
{
    uint8_t x = 0;

    for (size_t k = 0; k < n; k++) { x ^= p[k]; }

    sink = x;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) { return -1; }

    unsigned sel = data[0];
    size_t len = size - 1;
    uint8_t *buf = malloc(len ? len : 1);

    if (buf == NULL) { return 0; }

    memcpy(buf, data + 1, len);

    struct icom_network_packet_header hdr;
    icom_network_packet_parse_header(buf, len, &hdr);
    enum icom_network_packet_kind kind = icom_network_packet_classify(buf, len,
                                         (enum icom_network_socket_role)(sel % 3));
    (void) kind;

    switch ((sel >> 2) % 7)
    {
    case 0:
    {
        uint8_t reply;
        uint32_t time_ms;
        icom_network_packet_parse_ping(buf, len, &reply, &time_ms);
        break;
    }

    case 1:
    {
        struct icom_network_packet_civ civ;
        /* network_session.c copies civ.data[0 .. payload_length) into the CI-V reply queue; do the same read */
        if (icom_network_packet_parse_civ(buf, len, &civ) == RIG_OK) { consume(civ.data, civ.payload_length); }
        break;
    }

    case 2:
    {
        struct icom_network_packet_audio audio;
        /* network_session.c hands audio.data[0 .. payload_length) to the audio stream; do the same read */
        if (icom_network_packet_parse_audio(buf, len, &audio) == RIG_OK) { consume(audio.data, audio.payload_length); }
        break;
    }

    case 3:
    {
        struct icom_network_packet_login_response resp;
        icom_network_packet_parse_login_response(buf, len, &resp);
        break;
    }

    case 4:
    {
        struct icom_network_packet_status status;
        icom_network_packet_parse_status(buf, len, &status);
        break;
    }

    case 5:
    {
        struct icom_network_packet_capabilities caps;
        icom_network_packet_parse_capabilities(buf, len, &caps);
        break;
    }

    default:
        break; /* header + classifier only */
    }

    free(buf);
    return 0;
}
