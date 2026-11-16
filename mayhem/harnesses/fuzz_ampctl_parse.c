/*
 * Fuzz the ampctl / ampctld command interpreter (tests/ampctl_parse.c) against the dummy amplifier, the way
 * ampctld runs it on a client connection: interactive = 1, prompt = 0, send_cmd_term = '\r' (ampctld.c's
 * globals, defined below) and ampctl_parse(amp, fin, fout, NULL, 0).
 *
 * The input is a list of newline-separated records, as in fuzz_rigctl_parse. Each record picks one command
 * from the allow-list below (byte 0), a form/prefix (byte 1) and carries the raw argument text (the rest).
 * The interpreter has no command that sleeps, exits or reconfigures the port, so the allow-list is its whole
 * command table.
 *
 * State kept across inputs, on purpose: the function-local static last_was_ret in ampctl_parse() only decides
 * whether a blank line is skipped or answered and is rewritten by the first command of every input; the three
 * daemon globals are never written. Everything else is reset per input: the library statics (lib_state.c,
 * including the dummy amplifier's dummy_get_level.flag, which alternates the get_level values), the virtual
 * clock, and the amplifier itself.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <fcntl.h>
#include <unistd.h>

#include <hamlib/amplifier.h>

/* ampctld.c's daemon-mode settings, which ampctl_parse.c declares extern */
int interactive = 1;
int prompt = 0;
char send_cmd_term = '\r';

/* Compiled into this translation unit, like rigctl_parse.c in fuzz_rigctl_parse. */
#include "ampctl_parse.c"

struct cmd_name
{
    int cmd;           /* short command character, or 0 when the command only has a long name */
    const char *name;  /* long name, used as "\name" */
};

static const struct cmd_name allow[] =
{
    { 'F', "set_freq" }, { 'f', "get_freq" }, { 'l', "get_level" }, { 'L', "set_level" },
    { 'U', "set_func" }, { 'u', "get_func" }, { 'P', "set_parm" }, { 'p', "get_parm" },
    { 'G', "amp_op" }, { 'I', "set_input" }, { 'i', "get_input" }, { 'Y', "set_ant" },
    { 'y', "get_ant" }, { 's', "get_status" }, { 'w', "send_cmd" }, { 'W', "send_cmd_rx" },
    { 0, "dump_state" }, { '1', "dump_caps" }, { '_', "get_info" }, { 'R', "reset" },
    { 0, "set_powerstat" }, { 0, "get_powerstat" },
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
    AMP *amp;

    mayhem_clock_reset();
    mayhem_reset_library_state();

    if (size < 1) { return -1; }

    script = build_script(data, size, &script_len);

    if (script == NULL) { return 0; }

    amp = amp_init(AMP_MODEL_DUMMY);

    if (amp == NULL)
    {
        free(script);
        return 0;
    }

    fout = fopen("/dev/null", "w");

    if (fout != NULL && amp_open(amp) == RIG_OK)
    {
        char *line = script;
        char *script_end = script + script_len;

        /* One stream and one ampctl_parse() call per record: whatever is left on a line after a command's
         * arguments would otherwise be read as the next command, past the allow-list. */
        while (line < script_end)
        {
            char *eol = memchr(line, '\n', (size_t)(script_end - line));
            size_t len = (eol != NULL ? (size_t)(eol - line) : (size_t)(script_end - line)) + 1;
            FILE *fin = fmemopen(line, len, "r");

            if (fin == NULL) { break; }

            ampctl_parse(amp, fin, fout, NULL, 0);
            fclose(fin);
            line += len;
        }

        amp_close(amp);
    }

    if (fout != NULL) { fclose(fout); }

    amp_cleanup(amp);
    free(script);
    return 0;
}
