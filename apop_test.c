#define _POSIX_C_SOURCE 200809L

#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <ctype.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define BUF_SIZE 1024

struct opts {
    const char *host;
    const char *port;
    const char *user;
    const char *password;
    bool pop3s;
    bool pop3s_explicit;
    bool insecure;
    bool ja;
};

struct conn {
    int sock;
    SSL_CTX *ctx;
    SSL *ssl;
    bool tls_active;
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
            "使い方: %s -h <host> -u <user> -w <password> [オプション]\n"
            "オプション:\n"
            "  -h, --host      POP3サーバのホスト名またはIP (必須)\n"
            "  -p, --port      ポート番号 (--pop3s時は既定 995、それ以外は 110)\n"
            "  -u, --user      認証ユーザー名 (必須)\n"
            "  -w, --password  認証パスワード (必須)\n"
            "      --pop3s     POP3S (接続直後からTLS) を有効化\n"
            "  -k, --insecure  TLSサーバ証明書の検証をスキップ (テスト用)\n"
            "      --help      このヘルプを表示\n",
            prog);
    } else {
        fprintf(fp,
            "Usage: %s -h <host> -u <user> -w <password> [options]\n"
            "Options:\n"
            "  -h, --host      POP3 server hostname or IP (required)\n"
            "  -p, --port      Port number (default 995 for --pop3s, else 110)\n"
            "  -u, --user      Authentication username (required)\n"
            "  -w, --password  Authentication password (required)\n"
            "      --pop3s     Enable POP3S (implicit TLS on connect)\n"
            "  -k, --insecure  Skip TLS server certificate verification (testing)\n"
            "      --help      Show this help\n",
            prog);
    }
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

static bool has_opt_arg(const char *arg, const char *short_opt, const char *long_opt)
{
    size_t llen = strlen(long_opt);
    return (strcmp(arg, short_opt) == 0 ||
            strcmp(arg, long_opt) == 0 ||
            (strncmp(arg, long_opt, llen) == 0 && arg[llen] == '='));
}

static int parse_args(int argc, char **argv, struct opts *o)
{
    o->ja = is_lang_ja();
    o->host = NULL;
    o->port = NULL;
    o->user = NULL;
    o->password = NULL;
    o->pop3s = false;
    o->pop3s_explicit = false;
    o->insecure = false;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        const char *val = NULL;

        if (strcmp(arg, "--help") == 0) {
            print_usage(stdout, argv[0], o->ja);
            return 1;
        } else if (strcmp(arg, "--pop3s") == 0) {
            o->pop3s = true;
            o->pop3s_explicit = true;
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

    if (o->port != NULL && strcmp(o->port, "995") == 0) {
        o->pop3s = true;
    }

    if (o->port == NULL) {
        o->port = o->pop3s ? "995" : "110";
    }

    if (o->host == NULL || o->user == NULL || o->password == NULL) {
        fprintf(stderr,
            o->ja ? "エラー: --host, --user, --password は必須です\n"
                 : "Error: --host, --user, and --password are required\n");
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

static int calc_apop_digest(const char *banner, const char *password, char out_hex[33])
{
    const char *start = strchr(banner, '<');
    if (start == NULL) {
        return -1;
    }
    const char *end = strchr(start + 1, '>');
    if (end == NULL) {
        return -1;
    }

    size_t ts_len = (size_t)(end - start + 1);
    size_t pw_len = strlen(password);
    char *input = malloc(ts_len + pw_len + 1);
    if (input == NULL) {
        perror("malloc");
        return -1;
    }

    memcpy(input, start, ts_len);
    memcpy(input + ts_len, password, pw_len);
    input[ts_len + pw_len] = '\0';

    unsigned char hash[16];
    unsigned int hash_len = 0;
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (mdctx == NULL ||
        EVP_DigestInit_ex(mdctx, EVP_md5(), NULL) != 1 ||
        EVP_DigestUpdate(mdctx, input, ts_len + pw_len) != 1 ||
        EVP_DigestFinal_ex(mdctx, hash, &hash_len) != 1) {
        EVP_MD_CTX_free(mdctx);
        free(input);
        return -1;
    }

    EVP_MD_CTX_free(mdctx);
    free(input);

    for (size_t i = 0; i < 16; i++) {
        snprintf(out_hex + (i * 2), 3, "%02x", (unsigned int)hash[i]);
    }
    out_hex[32] = '\0';
    return 0;
}

int main(int argc, char **argv)
{
    struct opts o;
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

    if (o.pop3s) {
        if (enable_tls(&c, o.host, o.insecure, o.ja) != 0) {
            close_conn(&c);
            return 1;
        }
    }

    char buf[BUF_SIZE];
    if (recv_line(&c, buf, sizeof(buf)) <= 0) {
        close_conn(&c);
        return 1;
    }
    trim_crlf(buf);
    printf("<< %s\n", buf);

    char digest[33];
    if (calc_apop_digest(buf, o.password, digest) != 0) {
        fprintf(stderr,
            o.ja ? "バナーに APOP チャレンジ (<...>) が見つかりません\n"
                 : "No APOP challenge (<...>) found in banner\n");
        close_conn(&c);
        return 1;
    }

    char cmd[BUF_SIZE];
    int n = snprintf(cmd, sizeof(cmd), "APOP %s %s\r\n", o.user, digest);
    if (n < 0 || (size_t)n >= sizeof(cmd)) {
        fprintf(stderr, o.ja ? "APOP コマンドが長すぎます\n" : "APOP command too long\n");
        close_conn(&c);
        return 1;
    }

    printf(">> APOP %s %s\n", o.user, digest);
    if (raw_send(&c, cmd, (size_t)n) != 0 || recv_line(&c, buf, sizeof(buf)) <= 0) {
        close_conn(&c);
        return 1;
    }
    trim_crlf(buf);
    printf("<< %s\n", buf);

    if (strncmp(buf, "+OK", 3) != 0) {
        fprintf(stderr, o.ja ? "APOP 認証失敗\n" : "APOP authentication failed\n");
        close_conn(&c);
        return 1;
    }

    printf(">> QUIT\n");
    if (raw_send(&c, "QUIT\r\n", 6) == 0 && recv_line(&c, buf, sizeof(buf)) > 0) {
        trim_crlf(buf);
        printf("<< %s\n", buf);
    }

    close_conn(&c);
    return 0;
}
