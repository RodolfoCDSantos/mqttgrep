/*
 * mqttgrep - MQTT TCP traffic ladder diagram viewer (ncurses)
 * Inspired by sngrep: https://github.com/irontec/sngrep
 * Copyright (c) 2026 Rodolfo Santos - MIT License
 */
#define _DEFAULT_SOURCE
#include <arpa/inet.h>
#include <curses.h>
#include <pcap.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define RAW_MAX 64

typedef struct {
    struct timeval ts;
    int from_client;
    uint16_t sport, dport;
    uint8_t type, flags;
    uint8_t raw[RAW_MAX];
    size_t rawlen;
    char text[192];
} msg_t;

typedef struct {
    char client[INET_ADDRSTRLEN];
    char broker[INET_ADDRSTRLEN];
    msg_t *msgs;
    size_t count, cap;
} conv_t;

static conv_t *convs;
static size_t nconvs, capconvs;
static int link_type;
static uint16_t mqtt_port = 1883;
static pcap_t *live;

static unsigned u16(const uint8_t *p) { return ((unsigned)p[0] << 8) | p[1]; }

static void *xrealloc(void *ptr, size_t size) {
    void *n = realloc(ptr, size);
    if (!n) {
        endwin();
        fputs("out of memory\n", stderr);
        exit(1);
    }
    return n;
}

static const char *ptype(uint8_t t) {
    switch (t) {
    case 1: return "CONNECT";
    case 2: return "CONNACK";
    case 3: return "PUBLISH";
    case 4: return "PUBACK";
    case 5: return "PUBREC";
    case 6: return "PUBREL";
    case 7: return "PUBCOMP";
    case 8: return "SUBSCRIBE";
    case 9: return "SUBACK";
    case 10: return "UNSUBSCRIBE";
    case 11: return "UNSUBACK";
    case 12: return "PINGREQ";
    case 13: return "PINGRESP";
    case 14: return "DISCONNECT";
    default: return "UNKNOWN";
    }
}

static void describe(const uint8_t *p, size_t len, char *out, size_t n) {
    uint8_t type = p[0] >> 4, flags = p[0] & 0x0f;
    size_t i = 1, rem = 0, mult = 1;
    int qos = 0, retain = 0;

    while (i < len) {
        rem += (size_t)(p[i] & 0x7f) * mult;
        if (!(p[i] & 0x80)) { i++; break; }
        mult *= 128;
        if (++i > 4) break;
    }

    snprintf(out, n, "%s", ptype(type));

    if (type == 3) {
        qos = (flags >> 1) & 3;
        retain = flags & 1;
        if (i + 2 <= len) {
            unsigned tl = u16(p + i);
            i += 2;
            if (i + tl <= len) {
                char topic[96];
                size_t copy = tl < sizeof topic - 1 ? tl : sizeof topic - 1;
                memcpy(topic, p + i, copy);
                topic[copy] = 0;
                i += tl;
                size_t plen = rem > (size_t)(2 + tl) ? rem - 2 - tl : 0;
                if (qos) plen = plen > 2 ? plen - 2 : 0;
                snprintf(out, n, "PUBLISH topic='%s' qos=%d retain=%d len=%zu",
                         topic, qos, retain, plen);
            }
        }
    } else if (type == 8 || type == 10) {
        if (i + 2 <= len) {
            unsigned tl = u16(p + i);
            i += 2;
            if (i + tl <= len) {
                char topic[96];
                size_t copy = tl < sizeof topic - 1 ? tl : sizeof topic - 1;
                memcpy(topic, p + i, copy);
                topic[copy] = 0;
                if (type == 8)
                    snprintf(out, n, "SUBSCRIBE topic='%s'", topic);
                else
                    snprintf(out, n, "UNSUBSCRIBE topic='%s'", topic);
            }
        }
    } else if (type == 2) {
        if (rem >= 2 && i + 2 <= len)
            snprintf(out, n, "CONNACK rc=%u", p[i + 1]);
    }
}

static void fmt_time(const struct timeval *ts, char *out, size_t n) {
    struct tm tmv;
    char b[16];
    time_t s = ts->tv_sec;

    localtime_r(&s, &tmv);
    strftime(b, sizeof b, "%H:%M:%S", &tmv);
    snprintf(out, n, "%s.%03ld", b, (long)(ts->tv_usec / 1000));
}

static void add_msg(const char *src, const char *dst, int from_client, const struct timeval *ts,
                    uint16_t sport, uint16_t dport, const uint8_t *p, size_t plen) {
    const char *client = from_client ? src : dst;
    const char *broker = from_client ? dst : src;
    conv_t *c = NULL;
    msg_t *m;
    size_t i;

    for (i = 0; i < nconvs; i++)
        if (!strcmp(convs[i].client, client) && !strcmp(convs[i].broker, broker)) {
            c = &convs[i];
            break;
        }
    if (!c) {
        if (nconvs == capconvs) {
            capconvs = capconvs ? capconvs * 2 : 16;
            convs = xrealloc(convs, capconvs * sizeof(*convs));
        }
        c = &convs[nconvs++];
        memset(c, 0, sizeof(*c));
        snprintf(c->client, sizeof c->client, "%s", client);
        snprintf(c->broker, sizeof c->broker, "%s", broker);
    }
    if (c->count == c->cap) {
        c->cap = c->cap ? c->cap * 2 : 64;
        c->msgs = xrealloc(c->msgs, c->cap * sizeof(*c->msgs));
    }
    m = &c->msgs[c->count++];
    memset(m, 0, sizeof(*m));
    m->ts = *ts;
    m->from_client = from_client;
    m->sport = sport;
    m->dport = dport;
    m->type = p[0] >> 4;
    m->flags = p[0] & 0x0f;
    m->rawlen = plen < RAW_MAX ? plen : RAW_MAX;
    memcpy(m->raw, p, m->rawlen);
    describe(p, plen, m->text, sizeof m->text);
}

static void handle_packet(const struct pcap_pkthdr *h, const uint8_t *pkt) {
    size_t cap = h->caplen, off, ihl, t, thl, start, end, o;
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
    uint16_t sport, dport;
    int from_client;

    switch (link_type) {
    case DLT_EN10MB: {
        unsigned et;
        if (cap < 14)
            return;
        et = u16(pkt + 12);
        off = 14;
        if (et == 0x8100 && cap >= 18) {
            et = u16(pkt + 16);
            off = 18;
        }
        if (et != 0x0800)
            return;
        break;
    }
    case DLT_LINUX_SLL:
        if (cap < 16 || u16(pkt + 14) != 0x0800)
            return;
        off = 16;
        break;
    case DLT_RAW:
        off = 0;
        break;
    default:
        return;
    }

    if (cap < off + 20 || (pkt[off] >> 4) != 4 || pkt[off + 9] != 6)
        return;
    ihl = (size_t)(pkt[off] & 0x0f) * 4;
    t = off + ihl;
    if (ihl < 20 || cap < t + 20)
        return;
    thl = (size_t)(pkt[t + 12] >> 4) * 4;
    start = t + thl;
    end = off + u16(pkt + off + 2);
    if (end > cap)
        end = cap;
    if (thl < 20 || start >= end)
        return;

    sport = (uint16_t)u16(pkt + t);
    dport = (uint16_t)u16(pkt + t + 2);
    if (dport == mqtt_port)
        from_client = 1;
    else if (sport == mqtt_port)
        from_client = 0;
    else
        return;

    inet_ntop(AF_INET, pkt + off + 12, src, sizeof src);
    inet_ntop(AF_INET, pkt + off + 16, dst, sizeof dst);

    o = start;
    while (end - o >= 2) {
        const uint8_t *p = pkt + o;
        size_t rem = 0, mult = 1, hlen = 1, plen;
        size_t i = 1;

        while (i < 5 && o + i < end) {
            rem += (size_t)(p[i] & 0x7f) * mult;
            hlen++;
            if (!(p[i] & 0x80))
                break;
            mult *= 128;
            i++;
        }
        plen = hlen + rem;
        if (o + plen > end || plen < 2)
            break;
        add_msg(src, dst, from_client, &h->ts, sport, dport, p, plen);
        o += plen;
    }
}

static void pcap_cb(u_char *user, const struct pcap_pkthdr *h, const u_char *p) {
    (void)user;
    handle_packet(h, p);
}

static void poll_live(void) {
    if (live)
        pcap_dispatch(live, -1, pcap_cb, NULL);
}

static void draw_title(const char *text) {
    attron(COLOR_PAIR(2) | A_BOLD);
    mvhline(0, 0, ' ', COLS);
    mvprintw(0, 0, "%s", text);
    attroff(COLOR_PAIR(2) | A_BOLD);
}

static void draw_list(size_t sel) {
    int rows = LINES - 6, i;
    size_t top;

    if (rows < 1)
        rows = 1;
    top = sel >= (size_t)rows ? sel - (size_t)rows + 1 : 0;
    erase();
    draw_title(" MQTTGREP - A fast command line ladder diagram for MQTT traffic");

    attron(COLOR_PAIR(5));
    mvhline(2, 0, ' ', COLS);
    mvprintw(2, 2, "%-4s %-17s %-17s %-8s %s", "#", "Client", "Broker", "Msgs", "First seen");
    attroff(COLOR_PAIR(5));

    for (i = 0; i < rows && top + (size_t)i < nconvs; i++) {
        conv_t *c = &convs[top + (size_t)i];
        char tb[32];

        fmt_time(&c->msgs[0].ts, tb, sizeof tb);
        if (top + (size_t)i == sel) {
            attron(A_REVERSE);
            mvhline(3 + i, 0, ' ', COLS);
        }
        mvprintw(3 + i, 0, " %-4zu %-17s %-17s %-8zu %s", top + (size_t)i + 1, c->client, c->broker, c->count, tb);
        attroff(A_REVERSE);
    }
    if (!nconvs)
        mvprintw(4, 2, "No MQTT TCP traffic found yet.");

    attron(COLOR_PAIR(2));
    mvhline(LINES - 1, 0, ' ', COLS);
    mvprintw(LINES - 1, 0, " Up/Down = select | Enter = ladder diagram | q = quit");
    attroff(COLOR_PAIR(2));
    refresh();
}

static void ladder(size_t ci) {
    size_t sel = 0, top = 0;
    int detail = 0;

    for (;;) {
        conv_t *c;
        int lx = 18, rx = COLS - 8, rows, i, k;
        char tb[32], status[300];
        msg_t *cur = NULL;

        poll_live();
        c = &convs[ci];
        if (rx < lx + 30)
            rx = lx + 30;
        rows = (LINES - 9) / 2;
        if (rows < 1)
            rows = 1;
        if (c->count && sel >= c->count)
            sel = c->count - 1;
        if (sel < top)
            top = sel;
        if (sel >= top + (size_t)rows)
            top = sel - (size_t)rows + 1;

        erase();
        {
            char title[256];
            snprintf(title, sizeof title, " MQTTGREP - A fast command line ladder diagram for MQTT traffic (%zu messages)%s",
                     c->count, live ? " (live)" : "");
            draw_title(title);
        }

        attron(COLOR_PAIR(5));
        mvhline(2, 0, ' ', COLS);
        mvprintw(2, 2, "TIMESTAMP");
        mvprintw(2, lx + 2, "MESSAGES");
        attroff(COLOR_PAIR(5));

        attron(COLOR_PAIR(4) | A_BOLD);
        mvprintw(3, lx - 6, "%-13s", c->client);
        mvprintw(3, rx - 7, "%-13s", c->broker);
        attroff(COLOR_PAIR(4) | A_BOLD);

        mvvline(4, lx, '|', LINES - 7);
        mvvline(4, rx, '|', LINES - 7);

        for (i = 0; i < rows && top + (size_t)i < c->count; i++) {
            msg_t *m = &c->msgs[top + (size_t)i];
            int r = 5 + i * 2, pair, w = rx - lx - 4;

            pair = m->from_client ? 1 : 2;
            fmt_time(&m->ts, tb, sizeof tb);

            attron(COLOR_PAIR(2));
            mvprintw(r + 1, 0, "%s", tb);
            attroff(COLOR_PAIR(2));

            if (top + (size_t)i == sel)
                attron(A_REVERSE);
            attron(COLOR_PAIR(pair) | A_BOLD);
            mvprintw(r, lx + 2, "%.*s", w, m->text);
            attroff(COLOR_PAIR(pair) | A_BOLD);
            attroff(A_REVERSE);

            attron(COLOR_PAIR(pair) | A_BOLD);
            mvhline(r + 1, lx + 1, '-', rx - lx - 1);
            if (m->from_client)
                mvaddch(r + 1, rx - 1, '>');
            else
                mvaddch(r + 1, lx + 1, '<');
            attroff(COLOR_PAIR(pair) | A_BOLD);
        }

        if (c->count)
            cur = &c->msgs[sel];
        if (cur) {
            fmt_time(&cur->ts, tb, sizeof tb);
            snprintf(status, sizeof status, "%s - %s:%u -> %s:%u  type=%s flags=0x%02x",
                     tb, cur->from_client ? c->client : c->broker, cur->sport,
                     cur->from_client ? c->broker : c->client, cur->dport,
                     ptype(cur->type), cur->flags);
            if (detail) {
                char hx[3 * RAW_MAX + 8];
                size_t b, p = 0;

                for (b = 0; b < cur->rawlen; b++)
                    p += (size_t)snprintf(hx + p, sizeof hx - p, "%02x ", cur->raw[b]);
                hx[p] = 0;
                mvprintw(LINES - 4, 0, " raw: %.*s", COLS - 7, hx);
            }
        } else {
            snprintf(status, sizeof status, "No messages");
        }

        {
            int pad = (COLS - (int)strlen(status)) / 2;
            if (pad < 0)
                pad = 0;
            attron(COLOR_PAIR(2));
            mvprintw(LINES - 3, pad, "%s", status);
            attroff(COLOR_PAIR(2));
        }

        attron(COLOR_PAIR(2));
        mvhline(LINES - 1, 0, ' ', COLS);
        {
            const char *help = "Up/Down = select | PgUp/PgDn = scroll | Enter = raw hex | q = back";
            int pad = (COLS - (int)strlen(help)) / 2;
            if (pad < 0)
                pad = 0;
            mvprintw(LINES - 1, pad, "%s", help);
        }
        attroff(COLOR_PAIR(2));
        refresh();

        k = getch();
        if (k == ERR)
            continue;
        if (k == 'q' || k == 27)
            return;
        if ((k == KEY_UP || k == 'k') && sel > 0)
            sel--;
        else if ((k == KEY_DOWN || k == 'j') && sel + 1 < c->count)
            sel++;
        else if (k == KEY_PPAGE)
            sel = sel > (size_t)rows ? sel - (size_t)rows : 0;
        else if (k == KEY_NPAGE && c->count)
            sel = (sel + (size_t)rows < c->count) ? sel + (size_t)rows : c->count - 1;
        else if (k == 10 || k == KEY_ENTER)
            detail = !detail;
    }
}

static void run_ui(void) {
    size_t sel = 0;

    initscr();
    cbreak();
    noecho();
    keypad(stdscr, TRUE);
    curs_set(0);
    if (has_colors()) {
        start_color();
        use_default_colors();
        init_pair(1, COLOR_CYAN, -1);
        init_pair(2, COLOR_YELLOW, -1);
        init_pair(3, COLOR_RED, -1);
        init_pair(4, COLOR_CYAN, -1);
        init_pair(5, COLOR_BLACK, COLOR_YELLOW);
    }
    timeout(live ? 150 : -1);

    for (;;) {
        int k;

        poll_live();
        if (nconvs && sel >= nconvs)
            sel = nconvs - 1;
        draw_list(sel);
        k = getch();
        if (k == ERR)
            continue;
        if (k == 'q' || k == 27)
            break;
        if ((k == KEY_UP || k == 'k') && sel > 0)
            sel--;
        else if ((k == KEY_DOWN || k == 'j') && sel + 1 < nconvs)
            sel++;
        else if ((k == 10 || k == KEY_ENTER || k == ' ') && nconvs)
            ladder(sel);
    }
    endwin();
}

static void usage(const char *prog) {
    fprintf(stderr, "Usage: %s -r <file.pcap> | -i <interface> [-p port] [-f bpf-filter]\n", prog);
}

int main(int argc, char **argv) {
    const char *iface = NULL, *file = NULL, *filter = NULL;
    char fbuf[64], err[PCAP_ERRBUF_SIZE];
    struct bpf_program prog;
    pcap_t *h;
    int o;

    while ((o = getopt(argc, argv, "i:r:f:p:h")) != -1) {
        switch (o) {
        case 'i': iface = optarg; break;
        case 'r': file = optarg; break;
        case 'f': filter = optarg; break;
        case 'p': mqtt_port = (uint16_t)atoi(optarg); break;
        default: usage(argv[0]); return o == 'h' ? 0 : 1;
        }
    }
    if (!iface == !file) {
        usage(argv[0]);
        return 1;
    }
    if (!filter) {
        snprintf(fbuf, sizeof fbuf, "tcp port %u", mqtt_port);
        filter = fbuf;
    }

    if (file) {
        h = pcap_open_offline(file, err);
    } else {
        h = pcap_create(iface, err);
        if (h) {
            pcap_set_snaplen(h, 65535);
            pcap_set_promisc(h, 1);
            pcap_set_timeout(h, 100);
            if (pcap_activate(h) < 0) {
                fprintf(stderr, "Cannot activate %s: %s\n", iface, pcap_geterr(h));
                pcap_close(h);
                return 1;
            }
            pcap_setnonblock(h, 1, err);
        }
    }
    if (!h) {
        fprintf(stderr, "pcap error: %s\n", err);
        return 1;
    }
    if (pcap_compile(h, &prog, filter, 1, PCAP_NETMASK_UNKNOWN) < 0 || pcap_setfilter(h, &prog) < 0) {
        fprintf(stderr, "Invalid filter: %s\n", pcap_geterr(h));
        pcap_close(h);
        return 1;
    }
    pcap_freecode(&prog);
    link_type = pcap_datalink(h);

    if (file) {
        struct pcap_pkthdr *hdr;
        const u_char *data;

        while (pcap_next_ex(h, &hdr, &data) == 1)
            handle_packet(hdr, data);
        pcap_close(h);
    } else {
        live = h;
    }

    run_ui();
    if (live)
        pcap_close(live);
    return 0;
}
