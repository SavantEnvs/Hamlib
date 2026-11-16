/*
 * Fuzz the rotctl / rotctld command interpreter (tests/rotctl_parse.c) against the dummy rotator, the way
 * rotctld runs it on a client connection: rotctl_parse(rot, fin, fout, NULL, 0, interactive=1, prompt=0, '\r').
 *
 * The input is a list of newline-separated records, as in fuzz_rigctl_parse. Each record picks one command
 * from the allow-list below (byte 0), a form/prefix (byte 1) and carries the raw argument text (the rest).
 * Left out: pause (sleeps for the given seconds) and set_conf (changes the rotator's port/configuration).
 *
 * State kept across inputs, on purpose: the function-local static last_was_ret in rotctl_parse() only decides
 * whether a blank line is skipped or answered and is rewritten by the first command of every input;
 * next_word()'s reading_stdin is only used in non-interactive (command-line) mode, which this never enters.
 * Everything else is reset per input: the library statics (lib_state.c), the virtual clock (which also
 * drives gettimeofday() here, so the dummy rotator's simulated movement does not depend on host speed), and
 * the rotator itself. The dummy rotator's `simulating` flag is set to 1 on every rot_open of this model.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <fcntl.h>
#include <unistd.h>

#include <hamlib/rotator.h>

/* Compiled into this translation unit, like rigctl_parse.c in fuzz_rigctl_parse. */
#include "rotctl_parse.c"

struct cmd_name
{
    int cmd;           /* short command character, or 0 when the command only has a long name */
    const char *name;  /* long name, used as "\name" */
};

static const struct cmd_name allow[] =
{
    { 'P', "set_pos" }, { 'p', "get_pos" }, { 'K', "park" }, { 'S', "stop" }, { 'R', "reset" },
    { 'M', "move" }, { 'V', "set_level" }, { 'v', "get_level" }, { 'U', "set_func" },
    { 'u', "get_func" }, { 'X', "set_parm" }, { 'x', "get_parm" }, { 0, "get_conf" },
    { '_', "get_info" }, { 's', "get_status" }, { 'w', "send_cmd" }, { '1', "dump_caps" },
    { '3', "dump_conf" }, { 0, "dump_state" }, { 'L', "lonlat2loc" }, { 'l', "loc2lonlat" },
    { 'D', "dms2dec" }, { 'd', "dec2dms" }, { 'E', "dmmm2dec" }, { 'e', "dec2dmmm" },
    { 'B', "qrb" }, { 'A', "a_sp2a_lp" }, { 'a', "d_sp2d_lp" },
};

#define NALLOW (sizeof(allow) / sizeof(allow[0]))
#define MAX_NAME_LEN 24 /* >= strlen of the longest name in allow[]; checked in LLVMFuzzerInitialize */

static const char *const prefixes[] = { "", "+", ";", "|", ",", "\\" };

extern int LLVMFuzzerInitialize(int *argc, char ***argv);
extern void mayhem_clock_reset(void);
extern void mayhem_reset_library_state(void);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void) argc;
    (void) argv;

    for (size_t k = 0; k < NALLOW; k++)
    {
        if (strlen(allow[k].name) > MAX_NAME_LEN) { abort(); }
    }

    rig_set_debug(RIG_DEBUG_NONE);
    int devnull = open("/dev/null", O_WRONLY);

    if (devnull >= 0) { dup2(devnull, STDOUT_FILENO); close(devnull); } /* dump_conf and friends print to stdout */

    return 0;
}

/* Build the command text the interpreter will read from the fuzz input (see fuzz_rigctl_parse.c). */
static char *build_script(const uint8_t *data, size_t size, size_t *out_len)
{
    /* worst case: one input byte becomes prefix + backslash + name (at most MAX_NAME_LEN) + blank + newline */
    size_t cap = size * (MAX_NAME_LEN + 4) + 64;
    char *buf = malloc(cap);
    size_t n = 0;
    size_t i = 0;

    if (buf == NULL) { return NULL; }

    while (i < size)
    {
        size_t end = i;
        const struct cmd_name *e;
        unsigned flags;

        while (end < size && data[end] != '\n') { end++; }

        e = &allow[data[i] % NALLOW];
        flags = (i + 1 < end) ? data[i + 1] : 0;
        const char *pfx = prefixes[(flags >> 1) % (sizeof(prefixes) / sizeof(prefixes[0]))];
        int use_short = (flags & 1) && e->cmd != 0;

        n += (size_t) snprintf(buf + n, cap - n, "%s", pfx);

        if (use_short)
        {
            buf[n++] = (char) e->cmd;
        }
        else
        {
            n += (size_t) snprintf(buf + n, cap - n, "\\%s", e->name);
        }

        buf[n++] = ' ';

        /* Arguments stay printable ASCII (the protocol is text; a lone byte >= 0x80 is a command code). */
        for (size_t k = i + 2; k < end; k++)
        {
            unsigned char c = data[k] & 0x7f;
            buf[n++] = (char)((c < 0x20 && c != '\t') ? ' ' : c);
        }

        buf[n++] = '\n';
        i = end + 1;
    }

    *out_len = n;
    return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t script_len = 0;
    char *script;
    FILE *fout;
    ROT *rot;

    mayhem_clock_reset();
    mayhem_reset_library_state();

    if (size < 1) { return -1; }

    script = build_script(data, size, &script_len);

    if (script == NULL) { return 0; }

    rot = rot_init(ROT_MODEL_DUMMY);

    if (rot == NULL)
    {
        free(script);
        return 0;
    }

    fout = fopen("/dev/null", "w");

    if (fout != NULL && rot_open(rot) == RIG_OK)
    {
        char *line = script;
        char *script_end = script + script_len;

        /* One stream and one rotctl_parse() call per record: whatever is left on a line after a command's
         * arguments would otherwise be read as the next command, past the allow-list. */
        while (line < script_end)
        {
            char *eol = memchr(line, '\n', (size_t)(script_end - line));
            size_t len = (eol != NULL ? (size_t)(eol - line) : (size_t)(script_end - line)) + 1;
            FILE *fin = fmemopen(line, len, "r");

            if (fin == NULL) { break; }

            rotctl_parse(rot, fin, fout, NULL, 0, 1, 0, '\r');
            fclose(fin);
            line += len;
        }

        rot_close(rot);
    }

    if (fout != NULL) { fclose(fout); }

    rot_cleanup(rot);
    free(script);
    return 0;
}
