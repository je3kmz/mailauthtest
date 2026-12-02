#define _POSIX_C_SOURCE 200809L

#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <ctype.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#define BUF_SIZE 2048

struct smtp_opts {
    const char *host;
    const char *port;
    const char *from;
    const char *to;
    const char *subject;
    const char *user;
    const char *password;
    bool starttls;
    bool smtps;
    bool insecure;
    bool ja;
};

struct conn {
    int sock;
    SSL_CTX *ctx;
    SSL *ssl;
    bool tls_active;
};

struct auth_caps {
    bool plain;
    bool login;
    bool cram_md5;
};

static bool is_lang_ja(void)
{
    const char *lang = getenv("LANG");
    if (lang == NULL || lang[0] == '\0') {
        return false;
    }
    return (tolower((unsigned char)lang[0]) == 'j' &&
            tolower((unsigned char)lang[1]) == 'a');
}

static void print_usage(FILE *fp, const char *prog, bool ja)
{
    if (ja) {
        fprintf(fp,
            "使い方: %s -h <host> -f <from> -t <to> [オプション]\n"
            "オプション:\n"
            "  -h, --host      SMTPサーバのホスト名またはIP (必須)\n"
            "  -p, --port      ポート番号 (SMTPS: 465, STARTTLS: 587, 通常: 25)\n"
            "  -f, --from      送信元アドレス (必須)\n"
            "  -t, --to        宛先アドレス (必須)\n"
            "  -s, --subject   件名 (既定: FreeBSD SMTP Test)\n"
            "  -u, --user      SMTP AUTH ユーザー名 (任意、-wと併用)\n"
            "  -w, --password  SMTP AUTH パスワード (任意、-uと併用)\n"
            "      --starttls  STARTTLS を使用\n"
            "      --smtps     SMTPS (接続直後からTLS) を使用\n"
            "  -k, --insecure  TLSサーバ証明書の検証をスキップ (テスト用)\n"
            "      --help      このヘルプを表示\n",
            prog);
    } else {
        fprintf(fp,
            "Usage: %s -h <host> -f <from> -t <to> [options]\n"
            "Options:\n"
            "  -h, --host      SMTP server hostname or IP (required)\n"
            "  -p, --port      Port number (SMTPS: 465, STARTTLS: 587, default: 25)\n"
            "  -f, --from      Sender address (required)\n"
            "  -t, --to        Recipient address (required)\n"
            "  -s, --subject   Subject (default: FreeBSD SMTP Test)\n"
            "  -u, --user      SMTP AUTH username (optional, pair with -w)\n"
            "  -w, --password  SMTP AUTH password (optional, pair with -u)\n"
            "      --starttls  Use STARTTLS\n"
            "      --smtps     Use SMTPS (implicit TLS on connect)\n"
            "  -k, --insecure  Skip TLS server certificate verification (testing)\n"
            "      --help      Show this help\n",
            prog);
    }
}

static bool has_opt_arg(const char *arg, const char *short_opt, const char *long_opt)
{
    size_t llen = strlen(long_opt);
    return (strcmp(arg, short_opt) == 0 ||
            strcmp(arg, long_opt) == 0 ||
            (strncmp(arg, long_opt, llen) == 0 && arg[llen] == '='));
}

static bool match_opt_val(const char *arg, const char *short_opt,
                          const char *long_opt, const char **out_val,
                          int *idx, int argc, char **argv)
{
    size_t llen = strlen(long_opt);

    if (strcmp(arg, short_opt) == 0 || strcmp(arg, long_opt) == 0) {
        if (*idx + 1 >= argc) {
            return false;
        }
        *out_val = argv[++(*idx)];
        return true;
    }
    if (strncmp(arg, long_opt, llen) == 0 && arg[llen] == '=') {
        *out_val = arg + llen + 1;
        return true;
    }
    return false;
}

static int parse_args(int argc, char **argv, struct smtp_opts *o)
{
    o->ja = is_lang_ja();
    o->host = NULL;
    o->port = NULL;
    o->from = NULL;
    o->to = NULL;
    o->subject = "FreeBSD SMTP Test";
    o->user = NULL;
    o->password = NULL;
    o->starttls = false;
    o->smtps = false;
    o->insecure = false;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        const char *val = NULL;

        if (strcmp(arg, "--help") == 0) {
            print_usage(stdout, argv[0], o->ja);
            return 1;
        } else if (strcmp(arg, "--starttls") == 0) {
            o->starttls = true;
        } else if (strcmp(arg, "--smtps") == 0) {
            o->smtps = true;
        } else if (strcmp(arg, "-k") == 0 || strcmp(arg, "--insecure") == 0) {
            o->insecure = true;
        } else if (has_opt_arg(arg, "-h", "--host")) {
            if (!match_opt_val(arg, "-h", "--host", &val, &i, argc, argv)) {
                fprintf(stderr, o->ja ? "%s には値が必要です\n" : "%s requires an argument\n", arg);
                return -1;
            }
            o->host = val;
        } else if (has_opt_arg(arg, "-p", "--port")) {
            if (!match_opt_val(arg, "-p", "--port", &val, &i, argc, argv)) {
                fprintf(stderr, o->ja ? "%s には値が必要です\n" : "%s requires an argument\n", arg);
                return -1;
            }
            o->port = val;
        } else if (has_opt_arg(arg, "-f", "--from")) {
            if (!match_opt_val(arg, "-f", "--from", &val, &i, argc, argv)) {
                fprintf(stderr, o->ja ? "%s には値が必要です\n" : "%s requires an argument\n", arg);
                return -1;
            }
            o->from = val;
        } else if (has_opt_arg(arg, "-t", "--to")) {
            if (!match_opt_val(arg, "-t", "--to", &val, &i, argc, argv)) {
                fprintf(stderr, o->ja ? "%s には値が必要です\n" : "%s requires an argument\n", arg);
                return -1;
            }
            o->to = val;
        } else if (has_opt_arg(arg, "-s", "--subject")) {
            if (!match_opt_val(arg, "-s", "--subject", &val, &i, argc, argv)) {
                fprintf(stderr, o->ja ? "%s には値が必要です\n" : "%s requires an argument\n", arg);
                return -1;
            }
            o->subject = val;
        } else if (has_opt_arg(arg, "-u", "--user")) {
            if (!match_opt_val(arg, "-u", "--user", &val, &i, argc, argv)) {
                fprintf(stderr, o->ja ? "%s には値が必要です\n" : "%s requires an argument\n", arg);
                return -1;
            }
            o->user = val;
        } else if (has_opt_arg(arg, "-w", "--password")) {
            if (!match_opt_val(arg, "-w", "--password", &val, &i, argc, argv)) {
                fprintf(stderr, o->ja ? "%s には値が必要です\n" : "%s requires an argument\n", arg);
                return -1;
            }
            o->password = val;
        } else {
            fprintf(stderr, o->ja ? "不明なオプション: %s\n" : "Unknown option: %s\n", arg);
            print_usage(stderr, argv[0], o->ja);
            return -1;
        }
    }

    if (o->starttls && o->smtps) {
        fprintf(stderr,
            o->ja ? "エラー: --starttls と --smtps は同時に指定できません\n"
                 : "Error: --starttls and --smtps cannot be used together\n");
        return -1;
    }

    if (o->port != NULL) {
        if (strcmp(o->port, "465") == 0) {
            if (o->starttls) {
                fprintf(stderr,
                    o->ja ? "エラー: ポート 465 と --starttls は併用できません\n"
                         : "Error: port 465 cannot be used with --starttls\n");
                return -1;
            }
            o->smtps = true;
        } else if (strcmp(o->port, "587") == 0) {
            if (o->smtps) {
                fprintf(stderr,
                    o->ja ? "エラー: ポート 587 と --smtps は併用できません\n"
                         : "Error: port 587 cannot be used with --smtps\n");
                return -1;
            }
            o->starttls = true;
        }
    } else {
        if (o->smtps) {
            o->port = "465";
        } else if (o->starttls) {
            o->port = "587";
        } else {
            o->port = "25";
        }
    }

    if ((o->user == NULL) != (o->password == NULL)) {
        fprintf(stderr,
            o->ja ? "エラー: --user と --password は両方指定してください\n"
                 : "Error: both --user and --password must be specified\n");
        return -1;
    }

    if (o->host == NULL || o->from == NULL || o->to == NULL) {
        fprintf(stderr,
            o->ja ? "エラー: --host, --from, --to は必須です\n"
                 : "Error: --host, --from, and --to are required\n");
        print_usage(stderr, argv[0], o->ja);
        return -1;
    }

    return 0;
}

static int connect_tcp(const char *host, const char *port, bool ja)
{
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int err = getaddrinfo(host, port, &hints, &res);
    if (err != 0) {
        fprintf(stderr, "getaddrinfo(%s:%s): %s\n", host, port, gai_strerror(err));
        return -1;
    }

    int sock = -1;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock < 0) {
            continue;
        }
        if (connect(sock, rp->ai_addr, rp->ai_addrlen) == 0) {
            break;
        }
        close(sock);
        sock = -1;
    }

    freeaddrinfo(res);

    if (sock < 0) {
        fprintf(stderr, ja ? "接続失敗: %s:%s\n" : "Connection failed: %s:%s\n", host, port);
    }
    return sock;
}

static int enable_tls(struct conn *c, const char *hostname, bool insecure, bool ja)
{
    c->ctx = SSL_CTX_new(TLS_client_method());
    if (c->ctx == NULL) {
        ERR_print_errors_fp(stderr);
        return -1;
    }

    SSL_CTX_set_min_proto_version(c->ctx, TLS1_2_VERSION);

    if (insecure) {
        SSL_CTX_set_verify(c->ctx, SSL_VERIFY_NONE, NULL);
    } else {
        SSL_CTX_set_verify(c->ctx, SSL_VERIFY_PEER, NULL);
        if (SSL_CTX_set_default_verify_paths(c->ctx) != 1) {
            fprintf(stderr, ja ? "CA証明書の読み込みに失敗しました\n" : "Failed to load CA certificates\n");
            ERR_print_errors_fp(stderr);
            return -1;
        }
    }

    c->ssl = SSL_new(c->ctx);
    if (c->ssl == NULL) {
        ERR_print_errors_fp(stderr);
        return -1;
    }

    if (SSL_set_fd(c->ssl, c->sock) != 1 ||
        SSL_set_tlsext_host_name(c->ssl, hostname) != 1) {
        ERR_print_errors_fp(stderr);
        return -1;
    }

    if (!insecure && SSL_set1_host(c->ssl, hostname) != 1) {
        ERR_print_errors_fp(stderr);
        return -1;
    }

    if (SSL_connect(c->ssl) != 1) {
        fprintf(stderr, ja ? "TLSハンドシェイク失敗\n" : "TLS handshake failed\n");
        ERR_print_errors_fp(stderr);
        return -1;
    }

    c->tls_active = true;
    printf("[TLS] %s (%s)\n", SSL_get_version(c->ssl), SSL_get_cipher(c->ssl));
    return 0;
}

static void close_conn(struct conn *c)
{
    if (c->ssl != NULL) {
        if (c->tls_active) {
            SSL_shutdown(c->ssl);
        }
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->ctx != NULL) {
        SSL_CTX_free(c->ctx);
        c->ctx = NULL;
    }
    if (c->sock >= 0) {
        close(c->sock);
        c->sock = -1;
    }
    c->tls_active = false;
}

static int raw_send(const struct conn *c, const char *data, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        int n = c->tls_active
            ? SSL_write(c->ssl, data + sent, (int)(len - sent))
            : (int)send(c->sock, data + sent, len - sent, 0);
        if (n <= 0) {
            if (c->tls_active) {
                ERR_print_errors_fp(stderr);
            } else {
                perror("send");
            }
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static int recv_line(const struct conn *c, char *buf, size_t size)
{
    size_t idx = 0;
    while (idx + 1 < size) {
        char ch;
        int n = c->tls_active
            ? SSL_read(c->ssl, &ch, 1)
            : (int)recv(c->sock, &ch, 1, 0);
        if (n < 0) {
            if (c->tls_active) {
                ERR_print_errors_fp(stderr);
            } else {
                perror("recv");
            }
            return -1;
        }
        if (n == 0) {
            break;
        }
        buf[idx++] = ch;
        if (ch == '\n') {
            break;
        }
    }
    buf[idx] = '\0';
    return (int)idx;
}

static void trim_crlf(char *s)
{
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\r' || s[len - 1] == '\n')) {
        s[--len] = '\0';
    }
}

static bool equals_ci(const char *a, const char *b)
{
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static void parse_auth_mechs(const char *line, struct auth_caps *caps)
{
    /* 例: 250-AUTH PLAIN LOGIN CRAM-MD5 または 250 AUTH LOGIN PLAIN */
    const char *p = line;
    if (strlen(p) < 4) {
        return;
    }
    p += 4;
    if (strncasecmp(p, "AUTH", 4) != 0) {
        return;
    }
    p += 4;

    char tmp[BUF_SIZE];
    snprintf(tmp, sizeof(tmp), "%s", p);
    char *tok = strtok(tmp, " \t\r\n");
    while (tok != NULL) {
        if (equals_ci(tok, "PLAIN")) {
            caps->plain = true;
        } else if (equals_ci(tok, "LOGIN")) {
            caps->login = true;
        } else if (equals_ci(tok, "CRAM-MD5")) {
            caps->cram_md5 = true;
        }
        tok = strtok(NULL, " \t\r\n");
    }
}

static int expect_code(const struct conn *c, const char *prefix,
                       struct auth_caps *caps, char *last_line, size_t last_sz, bool ja)
{
    char line[BUF_SIZE];

    for (;;) {
        if (recv_line(c, line, sizeof(line)) <= 0) {
            return -1;
        }
        trim_crlf(line);
        printf("<< %s\n", line);

        if (caps != NULL) {
            parse_auth_mechs(line, caps);
        }
        if (last_line != NULL && last_sz > 0) {
            snprintf(last_line, last_sz, "%s", line);
        }

        if (strlen(line) >= 4 && line[3] == '-') {
            continue;
        }
        break;
    }

    if (strncmp(line, prefix, strlen(prefix)) != 0) {
        fprintf(stderr,
            ja ? "期待したSMTP応答 (%s) ではありません: %s\n"
               : "Unexpected SMTP response (expected %s): %s\n",
            prefix, line);
        return -1;
    }
    return 0;
}

static int send_cmd(const struct conn *c, const char *cmd, const char *expected_prefix,
                    struct auth_caps *caps, char *last_line, size_t last_sz, bool ja)
{
    char disp[BUF_SIZE];
    snprintf(disp, sizeof(disp), "%s", cmd);
    trim_crlf(disp);
    printf(">> %s\n", disp);

    if (raw_send(c, cmd, strlen(cmd)) != 0) {
        return -1;
    }
    return expect_code(c, expected_prefix, caps, last_line, last_sz, ja);
}

static int base64_encode(const unsigned char *src, size_t len, char *dst, size_t dst_sz)
{
    int out_len = EVP_EncodeBlock((unsigned char *)dst, src, (int)len);
    if (out_len < 0 || (size_t)out_len >= dst_sz) {
        return -1;
    }
    dst[out_len] = '\0';
    return out_len;
}

static int base64_decode(const char *src, unsigned char *dst, size_t dst_sz)
{
    size_t slen = strlen(src);
    if (slen == 0 || slen > 1024) {
        return -1;
    }
    int dec_len = EVP_DecodeBlock(dst, (const unsigned char *)src, (int)slen);
    if (dec_len < 0 || (size_t)dec_len > dst_sz) {
        return -1;
    }
    while (dec_len > 0 && dst[dec_len - 1] == '\0') {
        dec_len--;
    }
    return dec_len;
}

static int do_auth_plain(const struct conn *c, const char *user, const char *pass, bool ja)
{
    size_t ulen = strlen(user);
    size_t plen = strlen(pass);
    size_t raw_len = 1 + ulen + 1 + plen;
    unsigned char *raw = malloc(raw_len);
    if (raw == NULL) {
        perror("malloc");
        return -1;
    }

    raw[0] = '\0';
    memcpy(raw + 1, user, ulen);
    raw[1 + ulen] = '\0';
    memcpy(raw + 2 + ulen, pass, plen);

    char b64[BUF_SIZE];
    if (base64_encode(raw, raw_len, b64, sizeof(b64)) < 0) {
        free(raw);
        return -1;
    }
    free(raw);

    char cmd[BUF_SIZE];
    snprintf(cmd, sizeof(cmd), "AUTH PLAIN %s\r\n", b64);
    printf(">> AUTH PLAIN <base64>\n");
    if (raw_send(c, cmd, strlen(cmd)) != 0) {
        return -1;
    }
    return expect_code(c, "235", NULL, NULL, 0, ja);
}

static int do_auth_login(const struct conn *c, const char *user, const char *pass, bool ja)
{
    char b64_user[BUF_SIZE];
    char b64_pass[BUF_SIZE];
    if (base64_encode((const unsigned char *)user, strlen(user), b64_user, sizeof(b64_user)) < 0 ||
        base64_encode((const unsigned char *)pass, strlen(pass), b64_pass, sizeof(b64_pass)) < 0) {
        return -1;
    }

    if (send_cmd(c, "AUTH LOGIN\r\n", "334", NULL, NULL, 0, ja) != 0) {
        return -1;
    }

    char line[BUF_SIZE];
    snprintf(line, sizeof(line), "%s\r\n", b64_user);
    printf(">> <base64-username>\n");
    if (raw_send(c, line, strlen(line)) != 0 ||
        expect_code(c, "334", NULL, NULL, 0, ja) != 0) {
        return -1;
    }

    snprintf(line, sizeof(line), "%s\r\n", b64_pass);
    printf(">> <base64-password>\n");
    if (raw_send(c, line, strlen(line)) != 0 ||
        expect_code(c, "235", NULL, NULL, 0, ja) != 0) {
        return -1;
    }

    return 0;
}

static int do_auth_cram_md5(const struct conn *c, const char *user, const char *pass, bool ja)
{
    char chal_line[BUF_SIZE];
    if (send_cmd(c, "AUTH CRAM-MD5\r\n", "334", NULL, chal_line, sizeof(chal_line), ja) != 0) {
        return -1;
    }

    const char *b64_chal = chal_line + 4;
    while (*b64_chal == ' ') {
        b64_chal++;
    }

    unsigned char nonce[256];
    int nonce_len = base64_decode(b64_chal, nonce, sizeof(nonce));
    if (nonce_len < 0) {
        fprintf(stderr, ja ? "CRAM-MD5 チャレンジのデコード失敗\n" : "Failed to decode CRAM-MD5 challenge\n");
        return -1;
    }

    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mac_len = 0;
    if (HMAC(EVP_md5(), pass, (int)strlen(pass), nonce, (size_t)nonce_len, mac, &mac_len) == NULL) {
        return -1;
    }

    char hex[EVP_MAX_MD_SIZE * 2 + 1];
    for (unsigned int i = 0; i < mac_len; i++) {
        snprintf(hex + (i * 2), 3, "%02x", (unsigned int)mac[i]);
    }
    hex[mac_len * 2] = '\0';

    char plain_resp[BUF_SIZE];
    int plen = snprintf(plain_resp, sizeof(plain_resp), "%s %s", user, hex);
    if (plen < 0 || (size_t)plen >= sizeof(plain_resp)) {
        return -1;
    }

    char b64_resp[BUF_SIZE];
    if (base64_encode((const unsigned char *)plain_resp, (size_t)plen, b64_resp, sizeof(b64_resp)) < 0) {
        return -1;
    }

    char cmd[BUF_SIZE];
    snprintf(cmd, sizeof(cmd), "%s\r\n", b64_resp);
    printf(">> <cram-md5-response>\n");
    if (raw_send(c, cmd, strlen(cmd)) != 0) {
        return -1;
    }
    return expect_code(c, "235", NULL, NULL, 0, ja);
}

static int perform_auth(const struct conn *c, const struct auth_caps *caps,
                        const char *user, const char *pass, bool ja)
{
    if (caps->cram_md5) {
        return do_auth_cram_md5(c, user, pass, ja);
    }
    if (caps->plain) {
        return do_auth_plain(c, user, pass, ja);
    }
    if (caps->login) {
        return do_auth_login(c, user, pass, ja);
    }
    fprintf(stderr,
        ja ? "エラー: サーバが対応する AUTH 機構 (CRAM-MD5 / PLAIN / LOGIN) が見つかりません\n"
           : "Error: no supported AUTH mechanism (CRAM-MD5 / PLAIN / LOGIN) advertised by server\n");
    return -1;
}

int main(int argc, char **argv)
{
    struct smtp_opts o;
    int pr = parse_args(argc, argv, &o);
    if (pr != 0) {
        return (pr > 0) ? 0 : 1;
    }

    struct conn c = {
        .sock = connect_tcp(o.host, o.port, o.ja),
        .ctx = NULL,
        .ssl = NULL,
        .tls_active = false,
    };
    if (c.sock < 0) {
        return 1;
    }

    if (o.smtps) {
        if (enable_tls(&c, o.host, o.insecure, o.ja) != 0) {
            close_conn(&c);
            return 1;
        }
    }

    if (expect_code(&c, "220", NULL, NULL, 0, o.ja) != 0) {
        close_conn(&c);
        return 1;
    }

    struct auth_caps caps = {
        .plain = false,
        .login = false,
        .cram_md5 = false,
    };

    if (send_cmd(&c, "EHLO localhost\r\n", "250", &caps, NULL, 0, o.ja) != 0) {
        close_conn(&c);
        return 1;
    }

    if (o.starttls) {
        if (send_cmd(&c, "STARTTLS\r\n", "220", NULL, NULL, 0, o.ja) != 0) {
            close_conn(&c);
            return 1;
        }
        if (enable_tls(&c, o.host, o.insecure, o.ja) != 0) {
            close_conn(&c);
            return 1;
        }
        memset(&caps, 0, sizeof(caps));
        if (send_cmd(&c, "EHLO localhost\r\n", "250", &caps, NULL, 0, o.ja) != 0) {
            close_conn(&c);
            return 1;
        }
    }

    if (o.user != NULL && o.password != NULL) {
        if (perform_auth(&c, &caps, o.user, o.password, o.ja) != 0) {
            close_conn(&c);
            return 1;
        }
    }

    char cmd[BUF_SIZE];
    snprintf(cmd, sizeof(cmd), "MAIL FROM:<%s>\r\n", o.from);
    if (send_cmd(&c, cmd, "250", NULL, NULL, 0, o.ja) != 0) {
        close_conn(&c);
        return 1;
    }

    snprintf(cmd, sizeof(cmd), "RCPT TO:<%s>\r\n", o.to);
    if (send_cmd(&c, cmd, "250", NULL, NULL, 0, o.ja) != 0) {
        close_conn(&c);
        return 1;
    }

    if (send_cmd(&c, "DATA\r\n", "354", NULL, NULL, 0, o.ja) != 0) {
        close_conn(&c);
        return 1;
    }

    char msg[BUF_SIZE];
    int written = snprintf(msg, sizeof(msg),
        "From: <%s>\r\n"
        "To: <%s>\r\n"
        "Subject: %s\r\n"
        "\r\n"
        "Sent by FreeBSD smtp_test.\r\n"
        ".\r\n",
        o.from, o.to, o.subject);

    if (written < 0 || (size_t)written >= sizeof(msg)) {
        fprintf(stderr, o.ja ? "メッセージバッファが不足しています\n" : "Message buffer too small\n");
        close_conn(&c);
        return 1;
    }

    printf(">> (message body + CRLF.CRLF)\n");
    if (raw_send(&c, msg, (size_t)written) != 0 ||
        expect_code(&c, "250", NULL, NULL, 0, o.ja) != 0) {
        close_conn(&c);
        return 1;
    }

    send_cmd(&c, "QUIT\r\n", "221", NULL, NULL, 0, o.ja);
    close_conn(&c);
    return 0;
}
