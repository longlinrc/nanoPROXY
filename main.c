#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#if defined(PLATFORM_PS4)
#include <ps4/kernel.h>
#include <ps4/klog.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#define PAYLOAD_EXEC_NAME "nanoproxy-ps4.elf"
#elif defined(PLATFORM_PS5)
#include <ps5/kernel.h>
#include <ps5/klog.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#define PAYLOAD_EXEC_NAME "nanoproxy.elf"
#elif defined(PLATFORM_HOST)
#define PAYLOAD_EXEC_NAME "nanoproxy-host"
#else
#error "Define PLATFORM_PS4, PLATFORM_PS5, or PLATFORM_HOST"
#endif

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#ifndef NANOPROXY_VERSION
#define NANOPROXY_VERSION "0.0.2"
#endif

#ifndef NANOPROXY_BUILD_ID
#define NANOPROXY_BUILD_ID "dev"
#endif

#define APP_NAME "NanoPROXY"
#define APP_VERSION NANOPROXY_VERSION
#define APP_BUILD_ID NANOPROXY_BUILD_ID
#define DATA_DIR "/data/nanoproxy"
#define CONFIG_PATH DATA_DIR "/nanoproxy.ini"
#define LEGACY_LOCAL_NANODNS_CONFIG_PATH DATA_DIR "/nanodns.ini"
#define LEGACY_NANODNS_CONFIG_PATH "/data/nanodns/nanodns.ini"
#define DEFAULT_LOG_PATH DATA_DIR "/nanoproxy.log"
#define LEGACY_PID_PATH DATA_DIR "/nanoproxy.pid"

#define DEFAULT_DNS_PORT 53
#define DEFAULT_PROXY_PORT 8877
#define DEFAULT_SNI_PORT 443
#define DEFAULT_HTTP_PORT 80
#define DEFAULT_DNS_TIMEOUT_MS 2500
#define DEFAULT_PROXY_TIMEOUT_MS 10000
#define RELAY_IDLE_TIMEOUT_MS 60000
#define LISTENER_RETRY_MS 1000
#define OVERRIDE_TTL 60
#define SNI_DNS_TTL 10
#define DNS_CACHE_SIZE 128
#define DNS_CACHE_MIN_TTL 5
#define DNS_CACHE_MAX_TTL 60

#define MAX_DNS_PACKET 4096
#define MAX_HTTP_HEADER 16384
#define MAX_UPSTREAMS 8
#define MAX_PROXY_UPSTREAMS 8
#define MAX_PROXY_DNS 4
#define MAX_RULES 256
#define MAX_EXCEPTIONS 256
#define MAX_BYPASS 256
#define MAX_CONFIG_WARNINGS 128
#define MAX_CONFIG_WARNING_LEN 256
#define MAX_DOMAIN_LEN 256
#define MAX_LOG_PATH 256
#define MAX_DNS_WORKERS 16
#define MAX_PROXY_WORKERS 48
#define WORKER_STACK_SIZE (128 * 1024)

#define PRIVILEGED_AUTHID 0x4801000000000013L
#define KI_PID_OFFSET 72
#define KI_TDNAME_OFFSET 447

enum {
  LISTENER_DNS_IPV4 = 0,
  LISTENER_DNS_IPV6 = 1,
  LISTENER_PROXY_IPV4 = 2,
  LISTENER_SNI_IPV4 = 3,
  LISTENER_HTTP_IPV4 = 4,
  LISTENER_COUNT = 5,
};

#if defined(PLATFORM_PS5) || defined(PLATFORM_PS4)
int sceNetInit(void);
int sceNetPoolCreate(const char *name, int size, int flags);
int sceNetPoolDestroy(int memid);
int sceNetTerm(void);
int sceKernelSendNotificationRequest(int, void *, size_t, int);

typedef struct notify_request {
  char useless1[45];
  char message[3075];
} notify_request_t;
#endif

typedef struct {
  struct in_addr addr;
  char text[INET_ADDRSTRLEN];
} upstream_t;

typedef struct {
  struct in_addr addr;
  uint16_t port;
  char text[INET_ADDRSTRLEN + 8];
} proxy_upstream_t;

typedef struct {
  char mask[MAX_DOMAIN_LEN];
  struct in_addr addr;
  char text[INET_ADDRSTRLEN];
} override_rule_t;

typedef struct {
  char mask[MAX_DOMAIN_LEN];
} domain_rule_t;

typedef struct {
  char text[MAX_CONFIG_WARNING_LEN];
} config_warning_t;

typedef struct {
  upstream_t upstreams[MAX_UPSTREAMS];
  size_t upstream_count;
  upstream_t proxy_dns[MAX_PROXY_DNS];
  size_t proxy_dns_count;
  proxy_upstream_t proxy_upstreams[MAX_PROXY_UPSTREAMS];
  size_t proxy_upstream_count;
  override_rule_t rules[MAX_RULES];
  size_t rule_count;
  domain_rule_t exceptions[MAX_EXCEPTIONS];
  size_t exception_count;
  domain_rule_t bypass[MAX_BYPASS];
  size_t bypass_count;

  int timeout_ms;
  int proxy_timeout_ms;
  int debug_enabled;
  int quiet_enabled;
  int proxy_enabled;
  int dns_via_proxy;
  int bypass_lan;
  int transparent_sni;

  uint16_t dns_port;
  uint16_t proxy_port;
  uint16_t sni_port;
  uint16_t http_port;
  struct in_addr bind_addr;
  char bind_text[INET_ADDRSTRLEN];
  bool bind6_enabled;
  struct in6_addr bind6_addr;
  char bind6_text[INET6_ADDRSTRLEN];
  char log_path[MAX_LOG_PATH];

  config_warning_t warnings[MAX_CONFIG_WARNINGS];
  size_t warning_count;
} app_config_t;

typedef struct {
  uint16_t id;
  uint16_t flags;
  uint16_t qdcount;
  uint16_t ancount;
  uint16_t nscount;
  uint16_t arcount;
  size_t qname_offset;
  size_t question_end;
  char qname[MAX_DOMAIN_LEN];
  uint16_t qtype;
  uint16_t qclass;
} dns_question_t;

typedef struct {
  int fd;
  int family;
  int socktype;
  const char *name;
  bool retry_enabled;
  int64_t retry_at_ms;
} server_listener_t;

typedef struct {
  bool valid;
  char qname[MAX_DOMAIN_LEN];
  uint16_t qtype;
  uint8_t packet[MAX_DNS_PACKET];
  size_t packet_len;
  int64_t expires_at_ms;
  int64_t last_used_ms;
} dns_cache_entry_t;

typedef struct {
  const app_config_t *cfg;
  int server_fd;
  struct sockaddr_storage client_addr;
  socklen_t client_len;
  uint8_t request[MAX_DNS_PACKET];
  size_t request_len;
  dns_question_t question;
} dns_job_t;

typedef struct {
  const app_config_t *cfg;
  int client_fd;
  struct sockaddr_storage client_addr;
  bool is_transparent;
  bool is_tls;
} proxy_job_t;

static volatile sig_atomic_t g_running = 1;
static volatile sig_atomic_t g_sni_active = 0;
#if defined(PLATFORM_PS5) || defined(PLATFORM_PS4)
static int g_libnet_mem_id = -1;
#endif
static int g_debug_enabled = 1;
static FILE *g_log_file = NULL;

static pthread_mutex_t g_log_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_dns_cache_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_worker_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_worker_cond = PTHREAD_COND_INITIALIZER;

static dns_cache_entry_t g_dns_cache[DNS_CACHE_SIZE];
static int g_active_dns_workers = 0;
static int g_active_proxy_workers = 0;
static int64_t g_proxy_cooldown_until_ms = 0;

#if !defined(PLATFORM_HOST)
static const char *k_default_config =
    "# " APP_NAME " configuration\n"
    "[general]\n"
    "log=" DEFAULT_LOG_PATH "\n"
    "debug=0\n"
    "quiet=0\n"
    "bind=127.0.0.1\n"
    "bind6=off\n"
    "dns_port=53\n"
    "proxy_port=8877\n"
    "proxy_enabled=1\n"
    "\n"
    "[proxy]\n"
    "# Uncomment and set your LAN proxy (e.g. Clash) to enable proxy & SNI forwarding;\n"
    "# leave commented out for pure nanoDNS mode.\n"
    "# server=192.168.1.64:7897\n"
    "timeout_ms=10000\n"
    "dns_via_proxy=1\n"
    "bypass_lan=1\n"
    "transparent_sni=1\n"
    "\n"
    "[upstream]\n"
    "server=1.1.1.1\n"
    "server=8.8.8.8\n"
    "server=223.5.5.5\n"
    "timeout_ms=2500\n"
    "\n"
    "[bypass]\n"
    "localhost\n"
    "*.local\n"
    "*.lan\n"
    "\n"
    "[overrides]\n"
    "*.playstation.com=0.0.0.0\n"
    "*.playstation.com.*=0.0.0.0\n"
    "playstation.com=0.0.0.0\n"
    "*.playstation.net=0.0.0.0\n"
    "*.playstation.net.*=0.0.0.0\n"
    "*.psndl.net=0.0.0.0\n"
    "playstation.net=0.0.0.0\n"
    "psndl.net=0.0.0.0\n"
    "\n"
    "[exceptions]\n"
    "feature.api.playstation.com\n"
    "*.stun.playstation.net\n"
    "stun.*.playstation.net\n"
    "ena.net.playstation.net\n"
    "post.net.playstation.net\n"
    "gst.prod.dl.playstation.net\n";
#endif

/* ============================================================================
 * Logging & Time Utilities
 * ============================================================================ */

static int64_t
now_ms(void) {
  struct timeval tv;
  if(gettimeofday(&tv, NULL) != 0) {
    return 0;
  }
  return (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

static void
log_emit_direct(const char *buf, int to_debug) {
  pthread_mutex_lock(&g_log_mutex);
  if(g_log_file != NULL) {
    fputs(buf, g_log_file);
    fflush(g_log_file);
  }
  if(to_debug) {
    fputs(buf, stdout);
    fflush(stdout);
#if defined(PLATFORM_PS5) || defined(PLATFORM_PS4)
    klog_printf("%s", buf);
#endif
  }
  pthread_mutex_unlock(&g_log_mutex);
}

static int
logger_init(const app_config_t *cfg) {
  char buf[512];

  pthread_mutex_lock(&g_log_mutex);
  if(g_log_file != NULL) {
    fclose(g_log_file);
    g_log_file = NULL;
  }

  g_debug_enabled = cfg->debug_enabled ? 1 : 0;
  g_log_file = fopen(cfg->log_path, "w");
  if(g_log_file == NULL) {
    if(!g_debug_enabled) {
      g_debug_enabled = 1;
    }
    pthread_mutex_unlock(&g_log_mutex);
    snprintf(buf, sizeof(buf), "[nanoproxy] failed to open log file %s: %s\n",
             cfg->log_path, strerror(errno));
    log_emit_direct(buf, 1);
    return -1;
  }

  setvbuf(g_log_file, NULL, _IOLBF, 0);
  pthread_mutex_unlock(&g_log_mutex);
  return 0;
}

static void
logger_fini(void) {
  pthread_mutex_lock(&g_log_mutex);
  if(g_log_file != NULL) {
    fclose(g_log_file);
    g_log_file = NULL;
  }
  pthread_mutex_unlock(&g_log_mutex);
}

static void
log_printf(const char *fmt, ...) {
  char buf[1024];
  va_list ap;
  int written;

  va_start(ap, fmt);
  written = vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);

  if(written < 0) {
    return;
  }
  log_emit_direct(buf, g_debug_enabled);
}

static void
log_debug(const char *fmt, ...) {
  char buf[1024];
  va_list ap;
  int written;

  if(!g_debug_enabled) {
    return;
  }

  va_start(ap, fmt);
  written = vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);

  if(written < 0) {
    return;
  }
  log_emit_direct(buf, 1);
}

static void
log_errno(const char *what) {
  log_printf("[nanoproxy] %s: %s\n", what, strerror(errno));
}

/* ============================================================================
 * Byte & String Helpers
 * ============================================================================ */

static uint16_t
read_u16(const uint8_t *ptr) {
  return (uint16_t)(((uint16_t)ptr[0] << 8) | ptr[1]);
}

static uint32_t
read_u32(const uint8_t *ptr) {
  return ((uint32_t)ptr[0] << 24) | ((uint32_t)ptr[1] << 16) |
         ((uint32_t)ptr[2] << 8) | ptr[3];
}

static void
write_u16(uint8_t *ptr, uint16_t value) {
  ptr[0] = (uint8_t)((value >> 8) & 0xff);
  ptr[1] = (uint8_t)(value & 0xff);
}

static void
write_u32(uint8_t *ptr, uint32_t value) {
  ptr[0] = (uint8_t)((value >> 24) & 0xff);
  ptr[1] = (uint8_t)((value >> 16) & 0xff);
  ptr[2] = (uint8_t)((value >> 8) & 0xff);
  ptr[3] = (uint8_t)(value & 0xff);
}

static char *
ltrim(char *s) {
  while(*s && isspace((unsigned char)*s)) {
    ++s;
  }
  return s;
}

static void
rtrim(char *s) {
  size_t len = strlen(s);
  while(len > 0 && isspace((unsigned char)s[len - 1])) {
    s[--len] = '\0';
  }
}

static char *
trim(char *s) {
  s = ltrim(s);
  rtrim(s);
  return s;
}

static void
strip_inline_comment(char *s) {
  char *hash = strchr(s, '#');
  char *semi = strchr(s, ';');
  char *cut = NULL;

  if(hash && semi) {
    cut = hash < semi ? hash : semi;
  } else if(hash) {
    cut = hash;
  } else if(semi) {
    cut = semi;
  }

  if(cut) {
    *cut = '\0';
    rtrim(s);
  }
}

static void
normalize_domain(const char *input, char *output, size_t output_size) {
  size_t out = 0;

  if(output_size == 0) {
    return;
  }
  for(; *input != '\0' && out + 1 < output_size; ++input) {
    output[out++] = (char)tolower((unsigned char)*input);
  }
  while(out > 0 && output[out - 1] == '.') {
    --out;
  }
  output[out] = '\0';
}

static int
parse_int_strict(const char *text, int *value) {
  char *end = NULL;
  long parsed;

  errno = 0;
  parsed = strtol(text, &end, 10);
  if(errno != 0 || end == text || *end != '\0' || parsed < INT_MIN ||
     parsed > INT_MAX) {
    return -1;
  }
  *value = (int)parsed;
  return 0;
}

static bool
config_value_is_disabled(const char *value) {
  return !strcasecmp(value, "off") || !strcasecmp(value, "disabled") ||
         !strcasecmp(value, "none") || !strcasecmp(value, "no") ||
         !strcasecmp(value, "false") || !strcmp(value, "0");
}

static int
match_char_class(const char *mask, char ch, const char **next_mask) {
  bool negate = false;
  bool matched = false;
  const char *p = mask + 1;

  if(*p == '!' || *p == '^') {
    negate = true;
    ++p;
  }
  if(*p == ']') {
    matched = (ch == ']');
    ++p;
  }
  while(*p != '\0' && *p != ']') {
    unsigned char start;
    unsigned char end;
    if(*p == '\\' && p[1] != '\0') {
      start = (unsigned char)p[1];
      p += 2;
    } else {
      start = (unsigned char)*p++;
    }
    end = start;
    if(*p == '-' && p[1] != '\0' && p[1] != ']') {
      ++p;
      if(*p == '\\' && p[1] != '\0') {
        end = (unsigned char)p[1];
        p += 2;
      } else {
        end = (unsigned char)*p++;
      }
    }
    if((unsigned char)ch >= start && (unsigned char)ch <= end) {
      matched = true;
    }
  }
  if(*p != ']') {
    return -1;
  }
  *next_mask = p + 1;
  return (negate ? !matched : matched) ? 1 : 0;
}

static int
domain_mask_match(const char *mask, const char *domain) {
  const char *star_mask = NULL;
  const char *star_domain = NULL;

  while(*domain != '\0') {
    if(*mask == '*') {
      while(*mask == '*') {
        ++mask;
      }
      if(*mask == '\0') {
        return 1;
      }
      star_mask = mask;
      star_domain = domain;
      continue;
    }

    if(*mask == '?') {
      ++mask;
      ++domain;
      continue;
    }

    if(*mask == '[') {
      const char *next_mask = NULL;
      int cm = match_char_class(mask, *domain, &next_mask);
      if(cm == 1) {
        mask = next_mask;
        ++domain;
        continue;
      }
      if(cm == -1 && *mask == *domain) {
        ++mask;
        ++domain;
        continue;
      }
    } else {
      const char *m = mask;
      if(*m == '\\' && m[1] != '\0') {
        ++m;
      }
      if(*m == *domain) {
        mask = m + 1;
        ++domain;
        continue;
      }
    }

    if(star_mask != NULL) {
      mask = star_mask;
      domain = ++star_domain;
      continue;
    }
    return 0;
  }

  while(*mask == '*') {
    ++mask;
  }
  return *mask == '\0';
}

/* ============================================================================
 * Rule Matching (Exception ALWAYS > Override)
 * ============================================================================ */

static const domain_rule_t *
find_matching_exception(const app_config_t *cfg, const char *domain) {
  for(size_t i = 0; i < cfg->exception_count; ++i) {
    if(domain_mask_match(cfg->exceptions[i].mask, domain)) {
      return &cfg->exceptions[i];
    }
  }
  return NULL;
}

static const override_rule_t *
find_matching_override(const app_config_t *cfg, const char *domain) {
  for(size_t i = 0; i < cfg->rule_count; ++i) {
    if(domain_mask_match(cfg->rules[i].mask, domain)) {
      return &cfg->rules[i];
    }
  }
  return NULL;
}

static const domain_rule_t *
find_matching_bypass(const app_config_t *cfg, const char *domain) {
  for(size_t i = 0; i < cfg->bypass_count; ++i) {
    if(domain_mask_match(cfg->bypass[i].mask, domain)) {
      return &cfg->bypass[i];
    }
  }
  return NULL;
}

static bool
is_private_or_loopback_host(const char *host) {
  struct in_addr a4;
  struct in6_addr a6;

  if(!strcasecmp(host, "localhost") || !strcmp(host, "::1")) {
    return true;
  }

  if(inet_pton(AF_INET, host, &a4) == 1) {
    uint32_t ip = ntohl(a4.s_addr);
    uint8_t o1 = (uint8_t)((ip >> 24) & 0xff);
    uint8_t o2 = (uint8_t)((ip >> 16) & 0xff);
    if(o1 == 127 || o1 == 10 || o1 == 0) {
      return true;
    }
    if(o1 == 172 && o2 >= 16 && o2 <= 31) {
      return true;
    }
    if(o1 == 192 && o2 == 168) {
      return true;
    }
    if(o1 == 169 && o2 == 254) {
      return true;
    }
    return false;
  }

  if(inet_pton(AF_INET6, host, &a6) == 1) {
    if(IN6_IS_ADDR_LOOPBACK(&a6) || IN6_IS_ADDR_LINKLOCAL(&a6)) {
      return true;
    }
    if((a6.s6_addr[0] & 0xfe) == 0xfc) {
      return true;
    }
  }

  return false;
}

/* ============================================================================
 * Configuration Loading
 * ============================================================================ */

static void
config_add_warning(app_config_t *cfg, const char *fmt, ...) {
  va_list ap;
  if(cfg->warning_count >= MAX_CONFIG_WARNINGS) {
    return;
  }
  va_start(ap, fmt);
  vsnprintf(cfg->warnings[cfg->warning_count].text, MAX_CONFIG_WARNING_LEN, fmt,
            ap);
  va_end(ap);
  ++cfg->warning_count;
}

static int
config_set_bind_address(app_config_t *cfg, const char *ip) {
  if(inet_pton(AF_INET, ip, &cfg->bind_addr) != 1) {
    return -1;
  }
  snprintf(cfg->bind_text, sizeof(cfg->bind_text), "%s", ip);
  return 0;
}

static int
config_set_bind6_address(app_config_t *cfg, const char *ip) {
  if(inet_pton(AF_INET6, ip, &cfg->bind6_addr) != 1) {
    return -1;
  }
  cfg->bind6_enabled = true;
  snprintf(cfg->bind6_text, sizeof(cfg->bind6_text), "%s", ip);
  return 0;
}

static void
config_disable_bind6_address(app_config_t *cfg) {
  cfg->bind6_enabled = false;
  memset(&cfg->bind6_addr, 0, sizeof(cfg->bind6_addr));
  snprintf(cfg->bind6_text, sizeof(cfg->bind6_text), "off");
}

static int
config_add_upstream(app_config_t *cfg, const char *ip) {
  upstream_t *u;
  if(cfg->upstream_count >= MAX_UPSTREAMS) {
    return -1;
  }
  u = &cfg->upstreams[cfg->upstream_count];
  if(inet_pton(AF_INET, ip, &u->addr) != 1) {
    return -1;
  }
  snprintf(u->text, sizeof(u->text), "%s", ip);
  ++cfg->upstream_count;
  return 0;
}

static int
config_add_proxy_dns(app_config_t *cfg, const char *ip) {
  upstream_t *u;
  if(cfg->proxy_dns_count >= MAX_PROXY_DNS) {
    return -1;
  }
  u = &cfg->proxy_dns[cfg->proxy_dns_count];
  if(inet_pton(AF_INET, ip, &u->addr) != 1) {
    return -1;
  }
  snprintf(u->text, sizeof(u->text), "%s", ip);
  ++cfg->proxy_dns_count;
  return 0;
}

static int
config_add_proxy_upstream(app_config_t *cfg, const char *raw) {
  char buf[128];
  char *p = buf;
  char *colon;
  char *slash;
  int port = 7897;
  proxy_upstream_t *pu;

  if(cfg->proxy_upstream_count >= MAX_PROXY_UPSTREAMS) {
    return -1;
  }

  snprintf(buf, sizeof(buf), "%s", raw);
  if(!strncasecmp(p, "http://", 7)) {
    p += 7;
  } else if(!strncasecmp(p, "https://", 8)) {
    p += 8;
  }
  slash = strchr(p, '/');
  if(slash != NULL) {
    *slash = '\0';
  }

  colon = strrchr(p, ':');
  if(colon == NULL) {
    return -2;
  }
  *colon = '\0';
  if(parse_int_strict(colon + 1, &port) != 0 || port <= 0 || port > 65535) {
    return -2;
  }

  pu = &cfg->proxy_upstreams[cfg->proxy_upstream_count];
  if(inet_pton(AF_INET, p, &pu->addr) != 1) {
    return -2;
  }
  pu->port = (uint16_t)port;
  snprintf(pu->text, sizeof(pu->text), "%s:%d", p, port);
  ++cfg->proxy_upstream_count;
  return 0;
}

static int
config_add_rule(app_config_t *cfg, const char *mask, const char *ip) {
  override_rule_t *rule;
  if(cfg->rule_count >= MAX_RULES) {
    return -1;
  }
  rule = &cfg->rules[cfg->rule_count];
  if(inet_pton(AF_INET, ip, &rule->addr) != 1) {
    return -2;
  }
  snprintf(rule->mask, sizeof(rule->mask), "%s", mask);
  normalize_domain(rule->mask, rule->mask, sizeof(rule->mask));
  snprintf(rule->text, sizeof(rule->text), "%s", ip);
  ++cfg->rule_count;
  return 0;
}

static void
config_add_exception(app_config_t *cfg, const char *mask) {
  domain_rule_t *rule;
  if(cfg->exception_count >= MAX_EXCEPTIONS) {
    return;
  }
  rule = &cfg->exceptions[cfg->exception_count];
  snprintf(rule->mask, sizeof(rule->mask), "%s", mask);
  normalize_domain(rule->mask, rule->mask, sizeof(rule->mask));
  ++cfg->exception_count;
}

static void
config_add_bypass(app_config_t *cfg, const char *mask) {
  domain_rule_t *rule;
  if(cfg->bypass_count >= MAX_BYPASS) {
    return;
  }
  rule = &cfg->bypass[cfg->bypass_count];
  snprintf(rule->mask, sizeof(rule->mask), "%s", mask);
  normalize_domain(rule->mask, rule->mask, sizeof(rule->mask));
  ++cfg->bypass_count;
}

static void
config_set_defaults(app_config_t *cfg) {
  memset(cfg, 0, sizeof(*cfg));
  cfg->timeout_ms = DEFAULT_DNS_TIMEOUT_MS;
  cfg->proxy_timeout_ms = DEFAULT_PROXY_TIMEOUT_MS;
  cfg->debug_enabled = 0;
  cfg->quiet_enabled = 0;
  cfg->proxy_enabled = 1;
  cfg->dns_via_proxy = 1;
  cfg->bypass_lan = 1;
  cfg->transparent_sni = 1;
  cfg->dns_port = DEFAULT_DNS_PORT;
  cfg->proxy_port = DEFAULT_PROXY_PORT;
  cfg->sni_port = DEFAULT_SNI_PORT;
  cfg->http_port = DEFAULT_HTTP_PORT;
  (void)config_set_bind_address(cfg, "127.0.0.1");
  config_disable_bind6_address(cfg);
  snprintf(cfg->log_path, sizeof(cfg->log_path), "%s", DEFAULT_LOG_PATH);
}

static void
config_apply_builtin_upstreams(app_config_t *cfg) {
  cfg->upstream_count = 0;
  (void)config_add_upstream(cfg, "1.1.1.1");
  (void)config_add_upstream(cfg, "8.8.8.8");
  (void)config_add_upstream(cfg, "223.5.5.5");
}

static void
config_apply_builtin_proxy_dns(app_config_t *cfg) {
  cfg->proxy_dns_count = 0;
  (void)config_add_proxy_dns(cfg, "1.1.1.1");
  (void)config_add_proxy_dns(cfg, "8.8.8.8");
}

static void
config_apply_builtin_overrides(app_config_t *cfg) {
  cfg->rule_count = 0;
  (void)config_add_rule(cfg, "*.playstation.com", "0.0.0.0");
  (void)config_add_rule(cfg, "*.playstation.com.*", "0.0.0.0");
  (void)config_add_rule(cfg, "playstation.com", "0.0.0.0");
  (void)config_add_rule(cfg, "*.playstation.net", "0.0.0.0");
  (void)config_add_rule(cfg, "*.playstation.net.*", "0.0.0.0");
  (void)config_add_rule(cfg, "*.psndl.net", "0.0.0.0");
  (void)config_add_rule(cfg, "playstation.net", "0.0.0.0");
  (void)config_add_rule(cfg, "psndl.net", "0.0.0.0");
}

static void
config_apply_builtin_exceptions(app_config_t *cfg) {
  cfg->exception_count = 0;
  config_add_exception(cfg, "feature.api.playstation.com");
  config_add_exception(cfg, "*.stun.playstation.net");
  config_add_exception(cfg, "stun.*.playstation.net");
  config_add_exception(cfg, "ena.net.playstation.net");
  config_add_exception(cfg, "post.net.playstation.net");
  config_add_exception(cfg, "gst.prod.dl.playstation.net");
}

#if !defined(PLATFORM_HOST)
static int
ensure_runtime_dir_exists(const char *path) {
  struct stat st;
  if(stat(path, &st) == 0) {
    if(S_ISDIR(st.st_mode)) {
      return 0;
    }
    errno = ENOTDIR;
    return -1;
  }
  if(mkdir(path, 0777) != 0) {
    return -1;
  }
  return 1;
}

static int
ensure_default_config_exists(const char *path) {
  struct stat st;
  FILE *fp;

  if(stat(path, &st) == 0) {
    return 0;
  }
  fp = fopen(path, "w");
  if(fp == NULL) {
    return -1;
  }
  if(fputs(k_default_config, fp) == EOF) {
    fclose(fp);
    errno = EIO;
    return -1;
  }
  if(fclose(fp) != 0) {
    return -1;
  }
  return 1;
}
#endif

static int
load_config(const char *path, app_config_t *cfg) {
  enum {
    SECTION_NONE = 0,
    SECTION_GENERAL,
    SECTION_PROXY,
    SECTION_UPSTREAM,
    SECTION_BYPASS,
    SECTION_OVERRIDES,
    SECTION_EXCEPTIONS,
  } section = SECTION_NONE;
  FILE *fp;
  char line[512];
  size_t line_no = 0;
  bool replace_upstreams = false;
  bool replace_proxy_dns = false;
  bool saw_overrides_section = false;
  bool saw_exceptions_section = false;

  config_set_defaults(cfg);
  config_apply_builtin_upstreams(cfg);
  config_apply_builtin_proxy_dns(cfg);
  config_apply_builtin_overrides(cfg);
  config_apply_builtin_exceptions(cfg);

  fp = fopen(path, "r");
  if(fp == NULL) {
    return -1;
  }

  cfg->bypass_count = 0;

  while(fgets(line, sizeof(line), fp) != NULL) {
    char *s;
    char *eq;
    char *key;
    char *value;
    size_t raw_len = strlen(line);

    if(raw_len == sizeof(line) - 1 && line[raw_len - 1] != '\n') {
      int ch;
      while((ch = fgetc(fp)) != EOF && ch != '\n') {
      }
    }

    ++line_no;
    s = trim(line);
    if(*s == '\0' || *s == '#' || *s == ';') {
      continue;
    }

    if(*s == '[') {
      char *end = strchr(s, ']');
      if(end == NULL) {
        continue;
      }
      *end = '\0';
      s = trim(s + 1);
      if(!strcasecmp(s, "general") || !strcasecmp(s, "settings")) {
        section = SECTION_GENERAL;
      } else if(!strcasecmp(s, "proxy") || !strcasecmp(s, "proxies")) {
        section = SECTION_PROXY;
      } else if(!strcasecmp(s, "upstream") || !strcasecmp(s, "upstreams")) {
        section = SECTION_UPSTREAM;
      } else if(!strcasecmp(s, "bypass") || !strcasecmp(s, "direct")) {
        section = SECTION_BYPASS;
      } else if(!strcasecmp(s, "override") || !strcasecmp(s, "overrides")) {
        section = SECTION_OVERRIDES;
        if(!saw_overrides_section) {
          cfg->rule_count = 0;
          saw_overrides_section = true;
        }
      } else if(!strcasecmp(s, "exception") || !strcasecmp(s, "exceptions")) {
        section = SECTION_EXCEPTIONS;
        if(!saw_exceptions_section) {
          cfg->exception_count = 0;
          saw_exceptions_section = true;
        }
      } else {
        section = SECTION_NONE;
      }
      continue;
    }

    strip_inline_comment(s);
    if(*s == '\0') {
      continue;
    }

    if(section == SECTION_EXCEPTIONS) {
      eq = strchr(s, '=');
      if(eq != NULL) {
        *eq = '\0';
      }
      key = trim(s);
      if(*key != '\0') {
        size_t before = cfg->exception_count;
        config_add_exception(cfg, key);
        if(cfg->exception_count == before) {
          config_add_warning(cfg,
                             "[nanoproxy] warning: %s:%zu too many exception rules, ignoring '%s'\n",
                             path, line_no, key);
        }
      }
      continue;
    }

    if(section == SECTION_BYPASS) {
      eq = strchr(s, '=');
      if(eq != NULL) {
        *eq = '\0';
      }
      key = trim(s);
      if(*key != '\0') {
        size_t before = cfg->bypass_count;
        config_add_bypass(cfg, key);
        if(cfg->bypass_count == before) {
          config_add_warning(cfg,
                             "[nanoproxy] warning: %s:%zu too many bypass rules, ignoring '%s'\n",
                             path, line_no, key);
        }
      }
      continue;
    }

    eq = strchr(s, '=');
    if(eq == NULL) {
      continue;
    }
    *eq = '\0';
    key = trim(s);
    value = trim(eq + 1);
    if(*key == '\0' || *value == '\0') {
      continue;
    }

    if(section == SECTION_GENERAL) {
      if(!strcasecmp(key, "log")) {
        snprintf(cfg->log_path, sizeof(cfg->log_path), "%s", value);
      } else if(!strcasecmp(key, "debug")) {
        int v;
        if(parse_int_strict(value, &v) == 0) {
          cfg->debug_enabled = v != 0 ? 1 : 0;
        }
      } else if(!strcasecmp(key, "quiet")) {
        int v;
        if(parse_int_strict(value, &v) == 0) {
          cfg->quiet_enabled = v != 0 ? 1 : 0;
        }
      } else if(!strcasecmp(key, "bind")) {
        if(config_set_bind_address(cfg, value) != 0) {
          config_add_warning(cfg,
                             "[nanoproxy] warning: %s:%zu invalid bind '%s'\n",
                             path, line_no, value);
        }
      } else if(!strcasecmp(key, "bind6")) {
        if(config_value_is_disabled(value)) {
          config_disable_bind6_address(cfg);
        } else if(config_set_bind6_address(cfg, value) != 0) {
          config_add_warning(cfg,
                             "[nanoproxy] warning: %s:%zu invalid bind6 '%s'\n",
                             path, line_no, value);
        }
      } else if(!strcasecmp(key, "dns_port")) {
        int v;
        if(parse_int_strict(value, &v) == 0 && v > 0 && v <= 65535) {
          cfg->dns_port = (uint16_t)v;
        }
      } else if(!strcasecmp(key, "proxy_port")) {
        int v;
        if(parse_int_strict(value, &v) == 0 && v > 0 && v <= 65535) {
          cfg->proxy_port = (uint16_t)v;
        }
      } else if(!strcasecmp(key, "proxy_enabled")) {
        int v;
        if(parse_int_strict(value, &v) == 0) {
          cfg->proxy_enabled = v != 0 ? 1 : 0;
        }
      }
    } else if(section == SECTION_PROXY) {
      if(!strcasecmp(key, "server") || !strcasecmp(key, "upstream") ||
         !strcasecmp(key, "proxy")) {
        int rc = config_add_proxy_upstream(cfg, value);
        if(rc != 0) {
          config_add_warning(cfg,
                             "[nanoproxy] warning: %s:%zu invalid proxy server '%s'\n",
                             path, line_no, value);
        }
      } else if(!strcasecmp(key, "timeout_ms")) {
        int v;
        if(parse_int_strict(value, &v) == 0 && v > 0) {
          cfg->proxy_timeout_ms = v;
        }
      } else if(!strcasecmp(key, "dns_via_proxy")) {
        int v;
        if(parse_int_strict(value, &v) == 0) {
          cfg->dns_via_proxy = v != 0 ? 1 : 0;
        }
      } else if(!strcasecmp(key, "bypass_lan")) {
        int v;
        if(parse_int_strict(value, &v) == 0) {
          cfg->bypass_lan = v != 0 ? 1 : 0;
        }
      } else if(!strcasecmp(key, "transparent_sni")) {
        int v;
        if(parse_int_strict(value, &v) == 0) {
          cfg->transparent_sni = v != 0 ? 1 : 0;
        }
      } else if(!strcasecmp(key, "sni_port")) {
        int v;
        if(parse_int_strict(value, &v) == 0 && v > 0 && v <= 65535) {
          cfg->sni_port = (uint16_t)v;
        }
      } else if(!strcasecmp(key, "http_port")) {
        int v;
        if(parse_int_strict(value, &v) == 0 && v > 0 && v <= 65535) {
          cfg->http_port = (uint16_t)v;
        }
      } else if(!strcasecmp(key, "proxy_dns")) {
        if(!replace_proxy_dns) {
          cfg->proxy_dns_count = 0;
          replace_proxy_dns = true;
        }
        if(config_add_proxy_dns(cfg, value) != 0) {
          config_add_warning(cfg,
                             "[nanoproxy] warning: %s:%zu invalid proxy_dns '%s'\n",
                             path, line_no, value);
        }
      }
    } else if(section == SECTION_UPSTREAM) {
      if(!strcasecmp(key, "server") || !strcasecmp(key, "dns")) {
        if(!replace_upstreams) {
          cfg->upstream_count = 0;
          replace_upstreams = true;
        }
        if(config_add_upstream(cfg, value) != 0) {
          config_add_warning(cfg,
                             "[nanoproxy] warning: %s:%zu invalid upstream '%s'\n",
                             path, line_no, value);
        }
      } else if(!strcasecmp(key, "timeout_ms")) {
        int v;
        if(parse_int_strict(value, &v) == 0 && v > 0) {
          cfg->timeout_ms = v;
        }
      }
    } else if(section == SECTION_OVERRIDES) {
      int rc = config_add_rule(cfg, key, value);
      if(rc != 0) {
        config_add_warning(cfg,
                           "[nanoproxy] warning: %s:%zu invalid override '%s=%s'\n",
                           path, line_no, key, value);
      }
    }
  }

  fclose(fp);

  if(cfg->upstream_count == 0) {
    config_apply_builtin_upstreams(cfg);
  }
  if(cfg->proxy_dns_count == 0) {
    config_apply_builtin_proxy_dns(cfg);
  }
  return 0;
}

/* ============================================================================
 * Platform Helpers (PS5 / PS4 / Host)
 * ============================================================================ */

#if defined(PLATFORM_PS5)
static int
find_pid(const char *name) {
  int mib[4] = {1, 14, 8, 0};
  pid_t mypid = getpid();
  pid_t pid = -1;
  size_t buf_size = 0;
  uint8_t *buf = NULL;

  for(int attempt = 0; attempt < 3; ++attempt) {
    if(sysctl(mib, 4, NULL, &buf_size, NULL, 0) != 0 || buf_size == 0) {
      return -1;
    }
    buf_size += 4096;
    buf = malloc(buf_size);
    if(buf == NULL) {
      return -1;
    }
    if(sysctl(mib, 4, buf, &buf_size, NULL, 0) == 0) {
      break;
    }
    free(buf);
    buf = NULL;
    if(errno != ENOMEM) {
      return -1;
    }
  }
  if(buf == NULL) {
    return -1;
  }
  for(uint8_t *ptr = buf; ptr + sizeof(int) <= buf + buf_size;) {
    int ki_structsize = *(int *)ptr;
    if(ki_structsize <= 0 || ptr + ki_structsize > buf + buf_size) {
      break;
    }
    if(ki_structsize >= KI_TDNAME_OFFSET + 1) {
      pid_t ki_pid = *(pid_t *)&ptr[KI_PID_OFFSET];
      const char *ki_tdname = (const char *)&ptr[KI_TDNAME_OFFSET];
      size_t max_name = (size_t)(ki_structsize - KI_TDNAME_OFFSET);
      if(strnlen(ki_tdname, max_name) < max_name &&
         !strcasecmp(name, ki_tdname) && ki_pid != mypid) {
        pid = ki_pid;
      }
    }
    ptr += ki_structsize;
  }
  free(buf);
  return pid;
}

static int
terminate_existing_instances(const char *name) {
  pid_t pid;
  while((pid = find_pid(name)) > 0) {
    log_printf("[nanoproxy] terminating conflicting instance pid=%d name=%s\n",
               pid, name);
    if(kill(pid, SIGKILL) != 0) {
      log_errno("kill(conflicting instance)");
      return -1;
    }
    sleep(1);
  }
  return 0;
}

static void
terminate_all_conflicting_daemons(void) {
  static const char *const k_names[] = {
      PAYLOAD_EXEC_NAME,
      "nanodns.elf",
      "nanodns-ps4.elf",
      "nanodns",
      "nanoproxy",
  };
  for(size_t i = 0; i < sizeof(k_names) / sizeof(k_names[0]); ++i) {
    (void)terminate_existing_instances(k_names[i]);
  }
}
#endif

static int
elevate_privileges(void) {
#if defined(PLATFORM_PS5)
  pid_t pid = getpid();
  if(kernel_set_ucred_authid(pid, PRIVILEGED_AUTHID) != 0) {
    log_printf("[nanoproxy] unable to change AuthID for pid %d\n", pid);
    return -1;
  }
  log_printf("[nanoproxy] AuthID updated for pid %d\n", pid);
#endif
  return 0;
}

static int
net_init(void) {
#if defined(PLATFORM_PS5) || defined(PLATFORM_PS4)
  if(sceNetInit() != 0) {
    errno = EIO;
    log_errno("sceNetInit");
    return -1;
  }
  g_libnet_mem_id = sceNetPoolCreate("nanoproxy", 256 * 1024, 0);
  if(g_libnet_mem_id < 0) {
    errno = EIO;
    log_errno("sceNetPoolCreate");
    (void)sceNetTerm();
    return -1;
  }
#endif
  return 0;
}

static void
net_fini(void) {
#if defined(PLATFORM_PS5) || defined(PLATFORM_PS4)
  if(g_libnet_mem_id >= 0) {
    (void)sceNetPoolDestroy(g_libnet_mem_id);
    g_libnet_mem_id = -1;
  }
  (void)sceNetTerm();
#endif
}

static void
send_startup_notification(const app_config_t *cfg, bool dns_ok, bool proxy_ok) {
#if defined(PLATFORM_PS5) || defined(PLATFORM_PS4)
  notify_request_t req;
  memset(&req, 0, sizeof(req));
  if(dns_ok && proxy_ok) {
    snprintf(req.message, sizeof(req.message),
             "%s v%s (%s)\nDNS %s:%u | Proxy %s:%u", APP_NAME, APP_VERSION,
             APP_BUILD_ID, cfg->bind_text, cfg->dns_port, cfg->bind_text,
             cfg->proxy_port);
  } else if(dns_ok) {
    snprintf(req.message, sizeof(req.message), "%s v%s (%s)\nDNS %s:%u",
             APP_NAME, APP_VERSION, APP_BUILD_ID, cfg->bind_text,
             cfg->dns_port);
  } else {
    snprintf(req.message, sizeof(req.message),
             "%s v%s (%s)\nListener startup warning", APP_NAME, APP_VERSION,
             APP_BUILD_ID);
  }
  (void)sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
#else
  (void)cfg;
  (void)dns_ok;
  (void)proxy_ok;
#endif
}

/* ============================================================================
 * Low-Level TCP I/O Helpers
 * ============================================================================ */

static int
set_nonblocking(int fd, bool nb) {
  int flags = fcntl(fd, F_GETFL, 0);
  if(flags < 0) {
    return -1;
  }
  if(nb) {
    flags |= O_NONBLOCK;
  } else {
    flags &= ~O_NONBLOCK;
  }
  return fcntl(fd, F_SETFL, flags);
}

static void
set_tcp_nodelay(int fd) {
  int one = 1;
  (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

static int
poll_retry(struct pollfd *fds, nfds_t nfds, int timeout_ms) {
  int64_t deadline = timeout_ms >= 0 ? (now_ms() + timeout_ms) : -1;
  for(;;) {
    int rem = timeout_ms;
    if(deadline >= 0) {
      int64_t left = deadline - now_ms();
      if(left <= 0) {
        return 0;
      }
      rem = (int)left;
    }
    int rc = poll(fds, nfds, rem);
    if(rc < 0 && errno == EINTR) {
      continue;
    }
    return rc;
  }
}

static int
connect_tcp_ipv4_timeout(struct in_addr addr, uint16_t port, int timeout_ms) {
  struct sockaddr_in sin;
  int fd;
  int rc;

  fd = socket(AF_INET, SOCK_STREAM, 0);
  if(fd < 0) {
    return -1;
  }
  set_tcp_nodelay(fd);

  if(set_nonblocking(fd, true) != 0) {
    close(fd);
    return -1;
  }

  memset(&sin, 0, sizeof(sin));
  sin.sin_family = AF_INET;
  sin.sin_port = htons(port);
  sin.sin_addr = addr;

  rc = connect(fd, (struct sockaddr *)&sin, sizeof(sin));
  if(rc < 0 && errno != EINPROGRESS) {
    close(fd);
    return -1;
  }

  if(rc < 0) {
    struct pollfd pfd;
    int so_err = 0;
    socklen_t so_len = sizeof(so_err);

    pfd.fd = fd;
    pfd.events = POLLOUT;
    pfd.revents = 0;
    rc = poll_retry(&pfd, 1, timeout_ms);
    if(rc <= 0) {
      close(fd);
      return -1;
    }
    if(getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0 ||
       so_err != 0) {
      close(fd);
      return -1;
    }
  }

  (void)set_nonblocking(fd, false);
  return fd;
}

static int
send_all_timeout(int fd, const uint8_t *buf, size_t len, int timeout_ms) {
  size_t sent = 0;
  int64_t deadline = now_ms() + timeout_ms;

  while(sent < len) {
    int64_t rem = deadline - now_ms();
    struct pollfd pfd;
    ssize_t n;

    if(rem <= 0) {
      return -1;
    }
    pfd.fd = fd;
    pfd.events = POLLOUT;
    pfd.revents = 0;
    if(poll_retry(&pfd, 1, (int)rem) <= 0) {
      return -1;
    }

    n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
    if(n < 0) {
      if(errno == EINTR) {
        continue;
      }
      return -1;
    }
    if(n == 0) {
      return -1;
    }
    sent += (size_t)n;
  }
  return 0;
}

static int
recv_exact_timeout(int fd, uint8_t *buf, size_t len, int timeout_ms) {
  size_t got = 0;
  int64_t deadline = now_ms() + timeout_ms;

  while(got < len) {
    int64_t rem = deadline - now_ms();
    struct pollfd pfd;
    ssize_t n;

    if(rem <= 0) {
      return -1;
    }
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if(poll_retry(&pfd, 1, (int)rem) <= 0) {
      return -1;
    }

    n = recv(fd, buf + got, len - got, 0);
    if(n < 0) {
      if(errno == EINTR) {
        continue;
      }
      return -1;
    }
    if(n == 0) {
      return -1;
    }
    got += (size_t)n;
  }
  return 0;
}

/* Read HTTP headers up to "\r\n\r\n". Returns header_len (including \r\n\r\n)
 * via *out_hdr_len and total bytes read via *out_total_len. */
static int
recv_http_headers(int fd, uint8_t *buf, size_t cap, int timeout_ms,
                  size_t *out_hdr_len, size_t *out_total_len) {
  size_t total = 0;
  int64_t deadline = now_ms() + timeout_ms;

  while(total + 1 < cap) {
    int64_t rem = deadline - now_ms();
    struct pollfd pfd;
    size_t scan_start;
    ssize_t n;

    if(rem <= 0) {
      return -1;
    }
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if(poll_retry(&pfd, 1, (int)rem) <= 0) {
      return -1;
    }

    n = recv(fd, buf + total, cap - 1 - total, 0);
    if(n < 0) {
      if(errno == EINTR) {
        continue;
      }
      return -1;
    }
    if(n == 0) {
      return -1;
    }
    scan_start = total > 3 ? total - 3 : 0;
    total += (size_t)n;
    buf[total] = '\0';

    for(size_t i = scan_start; i + 3 < total; ++i) {
      if(buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' &&
         buf[i + 3] == '\n') {
        *out_hdr_len = i + 4;
        *out_total_len = total;
        return 0;
      }
    }
  }
  return -1;
}

/* Read HTTP response headers cleanly (1-byte peek/read or buffered) without
 * consuming bytes past \r\n\r\n when we only need the CONNECT response. */
static int
http_connect_tunnel(int fd, const char *target_host, uint16_t target_port,
                    int timeout_ms, uint8_t *extra_buf, size_t extra_cap,
                    size_t *extra_len) {
  char req[512];
  uint8_t resp[2048];
  size_t hdr_len = 0;
  size_t total_len = 0;
  int req_len;
  int status_code = 0;

  *extra_len = 0;
  req_len = snprintf(req, sizeof(req),
                     "CONNECT %s:%u HTTP/1.1\r\n"
                     "Host: %s:%u\r\n"
                     "Proxy-Connection: keep-alive\r\n"
                     "\r\n",
                     target_host, target_port, target_host, target_port);
  if(req_len <= 0 || (size_t)req_len >= sizeof(req)) {
    return -1;
  }

  if(send_all_timeout(fd, (const uint8_t *)req, (size_t)req_len, timeout_ms) !=
     0) {
    return -1;
  }

  if(recv_http_headers(fd, resp, sizeof(resp), timeout_ms, &hdr_len,
                       &total_len) != 0) {
    return -1;
  }

  if(sscanf((const char *)resp, "HTTP/%*d.%*d %d", &status_code) != 1 ||
     status_code < 200 || status_code >= 300) {
    return -1;
  }

  if(total_len > hdr_len) {
    size_t rem = total_len - hdr_len;
    if(rem > extra_cap) {
      return -1;
    }
    memcpy(extra_buf, resp + hdr_len, rem);
    *extra_len = rem;
  }
  return 0;
}

/* ============================================================================
 * DNS Parsing, Building, Cache & Forwarding
 * ============================================================================ */

static const char *
dns_type_to_string(uint16_t qtype) {
  switch(qtype) {
  case 1:
    return "A";
  case 5:
    return "CNAME";
  case 12:
    return "PTR";
  case 16:
    return "TXT";
  case 28:
    return "AAAA";
  case 33:
    return "SRV";
  case 65:
    return "HTTPS";
  case 255:
    return "ANY";
  default:
    return "OTHER";
  }
}

static int
dns_expand_name(const uint8_t *packet, size_t packet_len, size_t *offset,
                char *output, size_t output_len) {
  size_t cursor = *offset;
  size_t end_offset = (size_t)-1;
  size_t out = 0;
  int jumps = 0;

  if(output_len == 0) {
    return -1;
  }

  while(cursor < packet_len) {
    uint8_t len = packet[cursor];

    if((len & 0xc0) == 0xc0) {
      uint16_t ptr;
      if(cursor + 1 >= packet_len) {
        return -1;
      }
      ptr = (uint16_t)(((len & 0x3f) << 8) | packet[cursor + 1]);
      if(ptr >= packet_len || ++jumps > 16) {
        return -1;
      }
      if(end_offset == (size_t)-1) {
        end_offset = cursor + 2;
      }
      cursor = ptr;
      continue;
    }
    if((len & 0xc0) != 0) {
      return -1;
    }
    ++cursor;
    if(len == 0) {
      output[out] = '\0';
      *offset = end_offset == (size_t)-1 ? cursor : end_offset;
      return 0;
    }
    if(cursor + len > packet_len) {
      return -1;
    }
    if(out != 0) {
      if(out + 1 >= output_len) {
        return -1;
      }
      output[out++] = '.';
    }
    if(out + len >= output_len) {
      return -1;
    }
    memcpy(&output[out], &packet[cursor], len);
    out += len;
    cursor += len;
  }
  return -1;
}

static int
dns_parse_question(const uint8_t *packet, size_t packet_len,
                   dns_question_t *q) {
  size_t offset = 12;
  char normalized[MAX_DOMAIN_LEN];

  if(packet_len < 12) {
    return -1;
  }
  memset(q, 0, sizeof(*q));
  q->id = read_u16(&packet[0]);
  q->flags = read_u16(&packet[2]);
  q->qdcount = read_u16(&packet[4]);
  q->ancount = read_u16(&packet[6]);
  q->nscount = read_u16(&packet[8]);
  q->arcount = read_u16(&packet[10]);
  q->qname_offset = offset;

  if(q->qdcount == 0) {
    return -1;
  }
  if(dns_expand_name(packet, packet_len, &offset, q->qname,
                     sizeof(q->qname)) != 0) {
    return -1;
  }
  if(offset + 4 > packet_len) {
    return -1;
  }
  q->qtype = read_u16(&packet[offset]);
  q->qclass = read_u16(&packet[offset + 2]);
  q->question_end = offset + 4;

  normalize_domain(q->qname, normalized, sizeof(normalized));
  snprintf(q->qname, sizeof(q->qname), "%s", normalized);
  return 0;
}

static uint32_t
dns_extract_first_a_and_ttl(const uint8_t *packet, size_t packet_len,
                            char *ip_out, size_t ip_out_len) {
  dns_question_t q;
  size_t offset;
  uint32_t min_ttl = DNS_CACHE_MAX_TTL;
  bool found_ip = false;

  if(ip_out && ip_out_len > 0) {
    ip_out[0] = '\0';
  }
  if(dns_parse_question(packet, packet_len, &q) != 0) {
    return DNS_CACHE_MIN_TTL;
  }
  offset = q.question_end;
  for(size_t i = 0; i < q.ancount && offset < packet_len; ++i) {
    char name[MAX_DOMAIN_LEN];
    uint16_t type, rdlen;
    uint32_t ttl;

    if(dns_expand_name(packet, packet_len, &offset, name, sizeof(name)) != 0) {
      break;
    }
    if(offset + 10 > packet_len) {
      break;
    }
    type = read_u16(&packet[offset]);
    ttl = read_u32(&packet[offset + 4]);
    rdlen = read_u16(&packet[offset + 8]);
    offset += 10;
    if(offset + rdlen > packet_len) {
      break;
    }
    if(ttl < min_ttl) {
      min_ttl = ttl;
    }
    if(!found_ip && type == 1 && rdlen == 4 && ip_out && ip_out_len > 0) {
      if(inet_ntop(AF_INET, &packet[offset], ip_out, (socklen_t)ip_out_len) !=
         NULL) {
        found_ip = true;
      }
    }
    offset += rdlen;
  }
  if(min_ttl < DNS_CACHE_MIN_TTL) {
    min_ttl = DNS_CACHE_MIN_TTL;
  }
  if(min_ttl > DNS_CACHE_MAX_TTL) {
    min_ttl = DNS_CACHE_MAX_TTL;
  }
  return min_ttl;
}

static int
build_error_response(const uint8_t *request, const dns_question_t *question,
                     uint16_t rcode, uint8_t *response, size_t response_cap,
                     size_t *response_len) {
  if(response_cap < question->question_end) {
    return -1;
  }
  memcpy(response, request, question->question_end);
  write_u16(&response[2],
            (uint16_t)(0x8000 | (question->flags & 0x0100) | 0x0080 |
                       (rcode & 0x000f)));
  write_u16(&response[4], 1);
  write_u16(&response[6], 0);
  write_u16(&response[8], 0);
  write_u16(&response[10], 0);
  *response_len = question->question_end;
  return 0;
}

static int
build_override_response(const uint8_t *request, const dns_question_t *question,
                        const struct in_addr *addr, uint8_t *response,
                        size_t response_cap, size_t *response_len) {
  size_t offset = question->question_end;

  if(response_cap < offset + 16) {
    return -1;
  }
  memcpy(response, request, offset);
  write_u16(&response[2],
            (uint16_t)(0x8000 | (question->flags & 0x0100) | 0x0080));
  write_u16(&response[4], 1);
  write_u16(&response[6], 1);
  write_u16(&response[8], 0);
  write_u16(&response[10], 0);

  write_u16(&response[offset], 0xc00c);
  offset += 2;
  write_u16(&response[offset], 1);
  offset += 2;
  write_u16(&response[offset], 1);
  offset += 2;
  write_u32(&response[offset], OVERRIDE_TTL);
  offset += 4;
  write_u16(&response[offset], 4);
  offset += 2;
  memcpy(&response[offset], &addr->s_addr, 4);
  offset += 4;

  *response_len = offset;
  return 0;
}

static bool
dns_cache_lookup(const char *qname, uint16_t qtype, uint16_t req_id,
                 uint8_t *out, size_t out_cap, size_t *out_len) {
  int64_t now = now_ms();
  bool hit = false;

  pthread_mutex_lock(&g_dns_cache_mutex);
  for(size_t i = 0; i < DNS_CACHE_SIZE; ++i) {
    dns_cache_entry_t *e = &g_dns_cache[i];
    if(!e->valid) {
      continue;
    }
    if(e->expires_at_ms <= now) {
      e->valid = false;
      continue;
    }
    if(e->qtype == qtype && !strcmp(e->qname, qname) &&
       e->packet_len <= out_cap) {
      memcpy(out, e->packet, e->packet_len);
      write_u16(&out[0], req_id);
      *out_len = e->packet_len;
      e->last_used_ms = now;
      hit = true;
      break;
    }
  }
  pthread_mutex_unlock(&g_dns_cache_mutex);
  return hit;
}

static void
dns_cache_store(const char *qname, uint16_t qtype, const uint8_t *pkt,
                size_t pkt_len, uint32_t ttl_sec) {
  int64_t now = now_ms();
  size_t slot = 0;
  int64_t oldest = INT64_MAX;

  if(pkt_len < 12 || pkt_len > MAX_DNS_PACKET) {
    return;
  }
  if((read_u16(&pkt[2]) & 0x000f) != 0) {
    return;
  }

  pthread_mutex_lock(&g_dns_cache_mutex);
  for(size_t i = 0; i < DNS_CACHE_SIZE; ++i) {
    dns_cache_entry_t *e = &g_dns_cache[i];
    if(e->valid && e->qtype == qtype && !strcmp(e->qname, qname)) {
      slot = i;
      break;
    }
    if(!e->valid || e->expires_at_ms <= now) {
      slot = i;
      oldest = -1;
    } else if(oldest != -1 && e->last_used_ms < oldest) {
      oldest = e->last_used_ms;
      slot = i;
    }
  }

  dns_cache_entry_t *dst = &g_dns_cache[slot];
  dst->valid = true;
  snprintf(dst->qname, sizeof(dst->qname), "%s", qname);
  dst->qtype = qtype;
  memcpy(dst->packet, pkt, pkt_len);
  dst->packet_len = pkt_len;
  dst->expires_at_ms = now + (int64_t)ttl_sec * 1000;
  dst->last_used_ms = now;
  pthread_mutex_unlock(&g_dns_cache_mutex);
}

/* Resolve DNS over TCP through upstream HTTP proxy: CONNECT <dns_ip>:53 */
static int
forward_dns_via_proxy(const app_config_t *cfg, const uint8_t *request,
                      size_t request_len, uint16_t request_id,
                      uint8_t *response, size_t response_cap,
                      size_t *response_len, char *via, size_t via_len) {
  uint8_t framed[MAX_DNS_PACKET + 2];
  int timeout_ms = cfg->timeout_ms > 0 ? cfg->timeout_ms : DEFAULT_DNS_TIMEOUT_MS;

  if(!cfg->dns_via_proxy || cfg->proxy_upstream_count == 0 ||
     request_len > MAX_DNS_PACKET) {
    return -1;
  }

  int64_t now = now_ms();
  if(now < g_proxy_cooldown_until_ms) {
    return -1;
  }

  write_u16(framed, (uint16_t)request_len);
  memcpy(framed + 2, request, request_len);

  for(size_t p = 0; p < cfg->proxy_upstream_count; ++p) {
    const proxy_upstream_t *pu = &cfg->proxy_upstreams[p];
    for(size_t d = 0; d < cfg->proxy_dns_count; ++d) {
      const upstream_t *dns = &cfg->proxy_dns[d];
      uint8_t extra[512];
      size_t extra_len = 0;
      size_t extra_off = 0;
      uint8_t len_hdr[2];
      uint16_t resp_len;
      int fd;

      fd = connect_tcp_ipv4_timeout(pu->addr, pu->port, timeout_ms);
      if(fd < 0) {
        break;
      }

      if(http_connect_tunnel(fd, dns->text, 53, timeout_ms, extra,
                             sizeof(extra), &extra_len) != 0) {
        close(fd);
        continue;
      }

      if(send_all_timeout(fd, framed, request_len + 2, timeout_ms) != 0) {
        close(fd);
        continue;
      }

      for(size_t k = 0; k < 2; ++k) {
        if(extra_off < extra_len) {
          len_hdr[k] = extra[extra_off++];
        } else if(recv_exact_timeout(fd, &len_hdr[k], 1, timeout_ms) != 0) {
          close(fd);
          fd = -1;
          break;
        }
      }
      if(fd < 0) {
        continue;
      }

      resp_len = read_u16(len_hdr);
      if(resp_len < 12 || resp_len > response_cap) {
        close(fd);
        continue;
      }

      size_t avail = extra_len - extra_off;
      size_t copy_n = avail < resp_len ? avail : resp_len;
      if(copy_n > 0) {
        memcpy(response, extra + extra_off, copy_n);
      }
      if(copy_n < resp_len &&
         recv_exact_timeout(fd, response + copy_n, resp_len - copy_n,
                            timeout_ms) != 0) {
        close(fd);
        continue;
      }
      close(fd);

      if(read_u16(response) != request_id) {
        continue;
      }

      *response_len = resp_len;
      snprintf(via, via_len, "proxy:%s->%s:53", pu->text, dns->text);
      return 0;
    }
  }

  g_proxy_cooldown_until_ms = now_ms() + 15000;
  return -1;
}

/* Direct UDP DNS fallback (thread-safe: uses a per-query socket) */
static int
forward_dns_via_udp(const app_config_t *cfg, const uint8_t *request,
                    size_t request_len, uint16_t request_id,
                    uint8_t *response, size_t response_cap,
                    size_t *response_len, char *via, size_t via_len) {
  int64_t deadline_ms = now_ms() + cfg->timeout_ms;

  for(size_t i = 0; i < cfg->upstream_count; ++i) {
    struct sockaddr_in sin;
    struct pollfd pfd;
    int64_t rem = deadline_ms - now_ms();
    int fd;
    ssize_t n;

    if(rem <= 0) {
      break;
    }
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if(fd < 0) {
      continue;
    }

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(53);
    sin.sin_addr = cfg->upstreams[i].addr;

    if(connect(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0 ||
       send(fd, request, request_len, 0) < 0) {
      close(fd);
      continue;
    }

    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if(poll(&pfd, 1, (int)rem) <= 0 || (pfd.revents & POLLIN) == 0) {
      close(fd);
      continue;
    }

    n = recv(fd, response, response_cap, 0);
    close(fd);
    if(n >= 12 && read_u16(response) == request_id) {
      *response_len = (size_t)n;
      snprintf(via, via_len, "udp:%s", cfg->upstreams[i].text);
      return 0;
    }
  }
  return -1;
}

static void *
dns_worker_thread(void *arg) {
  dns_job_t *job = (dns_job_t *)arg;
  uint8_t response[MAX_DNS_PACKET];
  size_t response_len = 0;
  char via[64] = "";
  char ip_str[INET_ADDRSTRLEN] = "";
  int64_t start_ms = now_ms();
  int ok = -1;

  if(job->cfg->proxy_enabled && job->cfg->dns_via_proxy &&
     job->cfg->proxy_upstream_count > 0) {
    ok = forward_dns_via_proxy(job->cfg, job->request, job->request_len,
                               job->question.id, response, sizeof(response),
                               &response_len, via, sizeof(via));
  }
  if(ok != 0) {
    ok = forward_dns_via_udp(job->cfg, job->request, job->request_len,
                             job->question.id, response, sizeof(response),
                             &response_len, via, sizeof(via));
  }

  if(ok == 0) {
    dns_question_t parsed_resp;
    if(dns_parse_question(response, response_len, &parsed_resp) == 0) {
      uint32_t ttl =
          dns_extract_first_a_and_ttl(response, response_len, ip_str,
                                      sizeof(ip_str));
      dns_cache_store(job->question.qname, job->question.qtype, response,
                      response_len, ttl);
    }
    (void)sendto(job->server_fd, response, response_len, 0,
                 (const struct sockaddr *)&job->client_addr, job->client_len);
    log_debug("[nanoproxy] DNS-OK %s (%s) -> %s via=%s (%lldms)\n",
              job->question.qname, dns_type_to_string(job->question.qtype),
              ip_str[0] ? ip_str : "nodata/other", via,
              (long long)(now_ms() - start_ms));
  } else {
    log_printf("[nanoproxy] DNS-FAIL %s (%s) (%lldms)\n", job->question.qname,
               dns_type_to_string(job->question.qtype),
               (long long)(now_ms() - start_ms));
    if(build_error_response(job->request, &job->question, 2, response,
                            sizeof(response), &response_len) == 0) {
      (void)sendto(job->server_fd, response, response_len, 0,
                   (const struct sockaddr *)&job->client_addr, job->client_len);
    }
  }

  free(job);
  pthread_mutex_lock(&g_worker_mutex);
  --g_active_dns_workers;
  pthread_cond_broadcast(&g_worker_cond);
  pthread_mutex_unlock(&g_worker_mutex);
  return NULL;
}

static void
handle_dns_packet(const app_config_t *cfg, int server_fd,
                  const uint8_t *request, size_t request_len,
                  const struct sockaddr *client_addr, socklen_t client_len) {
  uint8_t response[MAX_DNS_PACKET];
  dns_question_t question;
  size_t response_len = 0;

  if(dns_parse_question(request, request_len, &question) != 0) {
    return;
  }

  /* 0. Literal IPv4 query (e.g. "127.0.0.1"): reply locally in 0ms */
  if(question.qdcount == 1 && question.qclass == 1) {
    struct in_addr lit_ip;
    if(inet_pton(AF_INET, question.qname, &lit_ip) == 1) {
      int rc;
      if(question.qtype == 1 || question.qtype == 255) {
        rc = build_override_response(request, &question, &lit_ip, response,
                                     sizeof(response), &response_len);
      } else {
        rc = build_error_response(request, &question, 0, response,
                                  sizeof(response), &response_len);
      }
      if(rc == 0) {
        (void)sendto(server_fd, response, response_len, 0, client_addr,
                     client_len);
      }
      return;
    }
  }

  /* 1. Strict rule priority: [exceptions] ALWAYS beats [overrides] */
  bool is_exception = false;
  bool is_bypass = false;
  if(question.qdcount == 1 && question.qclass == 1) {
    const domain_rule_t *exc = find_matching_exception(cfg, question.qname);
    if(exc != NULL) {
      is_exception = true;
      log_debug("[nanoproxy] DNS-EXCEPT %s (%s) matched='%s'\n",
                question.qname, dns_type_to_string(question.qtype), exc->mask);
    } else {
      const override_rule_t *rule = find_matching_override(cfg, question.qname);
      if(rule != NULL) {
        int rc;
        if(question.qtype == 1 || question.qtype == 255) {
          rc = build_override_response(request, &question, &rule->addr,
                                       response, sizeof(response),
                                       &response_len);
        } else {
          rc = build_error_response(request, &question, 0, response,
                                    sizeof(response), &response_len);
        }
        if(rc == 0) {
          (void)sendto(server_fd, response, response_len, 0, client_addr,
                       client_len);
          log_debug("[nanoproxy] DNS-OVERRIDE %s (%s) -> %s mask='%s'\n",
                    question.qname, dns_type_to_string(question.qtype),
                    rule->text, rule->mask);
        }
        return;
      }
    }

    if(is_private_or_loopback_host(question.qname) ||
       find_matching_bypass(cfg, question.qname) != NULL) {
      is_bypass = true;
    }

    /* 1b. Transparent SNI hijack: return 127.0.0.1 for local loopback clients
     * so apps that ignore system HTTP proxy connect to our local 443/80 SNI proxy */
    bool is_loopback_client = false;
    if(client_addr->sa_family == AF_INET) {
      const struct sockaddr_in *sin = (const struct sockaddr_in *)client_addr;
      is_loopback_client = (ntohl(sin->sin_addr.s_addr) >> 24) == 127;
    } else if(client_addr->sa_family == AF_INET6) {
      const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)client_addr;
      is_loopback_client = IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr);
    }
    if(is_loopback_client && !is_exception && !is_bypass &&
       cfg->proxy_enabled && cfg->transparent_sni &&
       cfg->proxy_upstream_count > 0 && g_sni_active) {
      int rc;
      if(question.qtype == 1 || question.qtype == 255) {
        struct in_addr loopback_ip;
        loopback_ip.s_addr = htonl(INADDR_LOOPBACK);
        rc = build_override_response(request, &question, &loopback_ip, response,
                                     sizeof(response), &response_len);
        if(rc == 0 && response_len >= 12) {
          /* Set shorter TTL (SNI_DNS_TTL) for transparent hijack */
          write_u32(&response[question.question_end + 6], SNI_DNS_TTL);
        }
      } else {
        rc = build_error_response(request, &question, 0, response,
                                  sizeof(response), &response_len);
      }
      if(rc == 0) {
        (void)sendto(server_fd, response, response_len, 0, client_addr,
                     client_len);
        log_debug("[nanoproxy] DNS-SNI %s (%s) -> %s\n", question.qname,
                  dns_type_to_string(question.qtype),
                  (question.qtype == 1 || question.qtype == 255) ? "127.0.0.1"
                                                                 : "nodata");
      }
      return;
    }
  }

  /* 2. Fast-path DNS cache hit */
  if(dns_cache_lookup(question.qname, question.qtype, question.id, response,
                      sizeof(response), &response_len)) {
    char ip_str[INET_ADDRSTRLEN] = "";
    (void)dns_extract_first_a_and_ttl(response, response_len, ip_str,
                                      sizeof(ip_str));
    (void)sendto(server_fd, response, response_len, 0, client_addr, client_len);
    log_debug("[nanoproxy] DNS-CACHE %s (%s) -> %s\n", question.qname,
              dns_type_to_string(question.qtype),
              ip_str[0] ? ip_str : "nodata/other");
    return;
  }

  /* 3. Offload upstream lookup to bounded detached worker thread */
  pthread_mutex_lock(&g_worker_mutex);
  if(g_active_dns_workers >= MAX_DNS_WORKERS) {
    pthread_mutex_unlock(&g_worker_mutex);
    log_printf("[nanoproxy] DNS-BUSY %s (workers=%d)\n", question.qname,
               MAX_DNS_WORKERS);
    if(build_error_response(request, &question, 2, response, sizeof(response),
                            &response_len) == 0) {
      (void)sendto(server_fd, response, response_len, 0, client_addr,
                   client_len);
    }
    return;
  }
  ++g_active_dns_workers;
  pthread_mutex_unlock(&g_worker_mutex);

  dns_job_t *job = calloc(1, sizeof(*job));
  if(job == NULL) {
    pthread_mutex_lock(&g_worker_mutex);
    --g_active_dns_workers;
    pthread_mutex_unlock(&g_worker_mutex);
    return;
  }

  job->cfg = cfg;
  job->server_fd = server_fd;
  memcpy(&job->client_addr, client_addr, client_len);
  job->client_len = client_len;
  memcpy(job->request, request, request_len);
  job->request_len = request_len;
  job->question = question;

  pthread_attr_t attr;
  pthread_t tid;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  pthread_attr_setstacksize(&attr, WORKER_STACK_SIZE);
  if(pthread_create(&tid, &attr, dns_worker_thread, job) != 0) {
    free(job);
    pthread_mutex_lock(&g_worker_mutex);
    --g_active_dns_workers;
    pthread_mutex_unlock(&g_worker_mutex);
  }
  pthread_attr_destroy(&attr);
}

/* ============================================================================
 * HTTP / HTTPS Proxy Engine
 * ============================================================================ */

static int
parse_host_port(const char *input, char *host_out, size_t host_cap,
                uint16_t *port_out, uint16_t default_port) {
  char buf[MAX_DOMAIN_LEN + 16];
  snprintf(buf, sizeof(buf), "%s", input);

  *port_out = default_port;
  if(buf[0] == '[') {
    char *close_br = strchr(buf, ']');
    if(close_br == NULL) {
      return -1;
    }
    *close_br = '\0';
    snprintf(host_out, host_cap, "%s", buf + 1);
    if(close_br[1] == ':') {
      int p = 0;
      if(parse_int_strict(close_br + 2, &p) != 0 || p <= 0 || p > 65535) {
        return -1;
      }
      *port_out = (uint16_t)p;
    }
    return 0;
  }

  char *colon = strrchr(buf, ':');
  if(colon != NULL) {
    int p = 0;
    *colon = '\0';
    if(parse_int_strict(colon + 1, &p) != 0 || p <= 0 || p > 65535) {
      return -1;
    }
    *port_out = (uint16_t)p;
  }
  if(buf[0] == '\0') {
    return -1;
  }
  snprintf(host_out, host_cap, "%s", buf);
  return 0;
}

static bool
extract_header_value(const char *headers, size_t hdr_len, const char *name,
                     char *out, size_t out_cap) {
  size_t name_len = strlen(name);
  const char *p = headers;
  const char *end = headers + hdr_len;

  /* Skip request line */
  const char *crlf = strstr(p, "\r\n");
  if(crlf == NULL || crlf >= end) {
    return false;
  }
  p = crlf + 2;

  while(p < end) {
    const char *line_end = strstr(p, "\r\n");
    if(line_end == NULL || line_end == p) {
      break;
    }
    if((size_t)(line_end - p) > name_len + 1 &&
       strncasecmp(p, name, name_len) == 0 && p[name_len] == ':') {
      const char *v = p + name_len + 1;
      while(v < line_end && (*v == ' ' || *v == '\t')) {
        ++v;
      }
      size_t vlen = (size_t)(line_end - v);
      while(vlen > 0 && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t')) {
        --vlen;
      }
      if(vlen >= out_cap) {
        vlen = out_cap - 1;
      }
      memcpy(out, v, vlen);
      out[vlen] = '\0';
      return true;
    }
    p = line_end + 2;
  }
  return false;
}

static bool
is_hop_by_hop_header(const char *line, size_t line_len) {
  static const char *const k_strip[] = {
      "Proxy-Connection:", "Connection:", "Keep-Alive:",
      "Upgrade:",          "HTTP2-Settings:",
  };
  for(size_t i = 0; i < sizeof(k_strip) / sizeof(k_strip[0]); ++i) {
    size_t klen = strlen(k_strip[i]);
    if(line_len >= klen && strncasecmp(line, k_strip[i], klen) == 0) {
      return true;
    }
  }
  return false;
}

static int
connect_direct_host(const char *host, uint16_t port, int timeout_ms) {
  struct in_addr a4;
  if(inet_pton(AF_INET, host, &a4) == 1) {
    return connect_tcp_ipv4_timeout(a4, port, timeout_ms);
  }

  struct addrinfo hints, *res = NULL, *it;
  char port_str[16];
  int fd = -1;

  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  snprintf(port_str, sizeof(port_str), "%u", port);

  if(getaddrinfo(host, port_str, &hints, &res) != 0 || res == NULL) {
    return -1;
  }
  for(it = res; it != NULL; it = it->ai_next) {
    if(it->ai_family == AF_INET) {
      const struct sockaddr_in *sin = (const struct sockaddr_in *)it->ai_addr;
      fd = connect_tcp_ipv4_timeout(sin->sin_addr, port, timeout_ms);
      if(fd >= 0) {
        break;
      }
    }
  }
  freeaddrinfo(res);
  return fd;
}

static void
relay_streams(int client_fd, int upstream_fd, uint64_t *tx_out,
              uint64_t *rx_out) {
  uint8_t buf[16384];
  bool client_eof = false;
  bool upstream_eof = false;
  uint64_t tx = 0;
  uint64_t rx = 0;

  while(!client_eof || !upstream_eof) {
    struct pollfd pfds[2];
    nfds_t nfds = 0;
    int idx_c = -1;
    int idx_u = -1;
    int rc;

    if(!client_eof) {
      idx_c = (int)nfds;
      pfds[nfds].fd = client_fd;
      pfds[nfds].events = POLLIN;
      pfds[nfds].revents = 0;
      ++nfds;
    }
    if(!upstream_eof) {
      idx_u = (int)nfds;
      pfds[nfds].fd = upstream_fd;
      pfds[nfds].events = POLLIN;
      pfds[nfds].revents = 0;
      ++nfds;
    }

    rc = poll(pfds, nfds, RELAY_IDLE_TIMEOUT_MS);
    if(rc <= 0) {
      if(rc < 0 && errno == EINTR) {
        continue;
      }
      break;
    }

    if(idx_c >= 0 && (pfds[idx_c].revents & (POLLIN | POLLHUP | POLLERR))) {
      ssize_t n = recv(client_fd, buf, sizeof(buf), 0);
      if(n < 0 && errno == EINTR) {
        continue;
      }
      if(n <= 0) {
        client_eof = true;
        (void)shutdown(upstream_fd, SHUT_WR);
      } else {
        if(send_all_timeout(upstream_fd, buf, (size_t)n, 15000) != 0) {
          break;
        }
        tx += (uint64_t)n;
      }
    }

    if(idx_u >= 0 && (pfds[idx_u].revents & (POLLIN | POLLHUP | POLLERR))) {
      ssize_t n = recv(upstream_fd, buf, sizeof(buf), 0);
      if(n < 0 && errno == EINTR) {
        continue;
      }
      if(n <= 0) {
        upstream_eof = true;
        (void)shutdown(client_fd, SHUT_WR);
      } else {
        if(send_all_timeout(client_fd, buf, (size_t)n, 15000) != 0) {
          break;
        }
        rx += (uint64_t)n;
      }
    }
  }

  *tx_out = tx;
  *rx_out = rx;
}

static void
send_http_error(int fd, const char *status) {
  char msg[256];
  int len = snprintf(msg, sizeof(msg),
                     "HTTP/1.1 %s\r\n"
                     "Content-Length: 0\r\n"
                     "Connection: close\r\n"
                     "\r\n",
                     status);
  if(len > 0) {
    (void)send_all_timeout(fd, (const uint8_t *)msg, (size_t)len, 3000);
  }
}

static int
send_rewritten_http_request(int fd, const char *method, const char *target_line,
                            const char *raw_hdrs, size_t hdr_len,
                            bool to_proxy, int timeout_ms) {
  char out[MAX_HTTP_HEADER + 512];
  size_t pos = 0;
  const char *p = raw_hdrs;
  const char *end = raw_hdrs + hdr_len;
  const char *first_crlf = strstr(p, "\r\n");

  if(first_crlf == NULL || first_crlf >= end) {
    return -1;
  }

  {
    int wn = snprintf(out + pos, sizeof(out) - pos, "%s %s HTTP/1.1\r\n",
                      method, target_line);
    if(wn < 0 || (size_t)wn >= sizeof(out) - pos) {
      return -1;
    }
    pos += (size_t)wn;
  }
  p = first_crlf + 2;

  while(p < end) {
    const char *line_end = strstr(p, "\r\n");
    if(line_end == NULL || line_end == p) {
      break;
    }
    size_t line_len = (size_t)(line_end - p);
    if(!is_hop_by_hop_header(p, line_len)) {
      if(pos + line_len + 2 >= sizeof(out) - 64) {
        return -1;
      }
      memcpy(out + pos, p, line_len);
      pos += line_len;
      out[pos++] = '\r';
      out[pos++] = '\n';
    }
    p = line_end + 2;
  }

  {
    const char *tail = to_proxy ? "Connection: close\r\n"
                                  "Proxy-Connection: close\r\n\r\n"
                                : "Connection: close\r\n\r\n";
    int wn = snprintf(out + pos, sizeof(out) - pos, "%s", tail);
    if(wn < 0 || (size_t)wn >= sizeof(out) - pos) {
      return -1;
    }
    pos += (size_t)wn;
  }

  return send_all_timeout(fd, (const uint8_t *)out, pos, timeout_ms);
}

static void *
proxy_worker_thread(void *arg) {
  proxy_job_t *job = (proxy_job_t *)arg;
  const app_config_t *cfg = job->cfg;
  int client_fd = job->client_fd;
  uint8_t req_buf[MAX_HTTP_HEADER];
  size_t hdr_len = 0;
  size_t total_len = 0;
  char method[16] = "";
  char raw_target[2048] = "";
  char version[16] = "";
  char host[MAX_DOMAIN_LEN] = "";
  char norm_host[MAX_DOMAIN_LEN] = "";
  char origin_path[2048] = "/";
  char absolute_url[2560] = "";
  uint16_t port = 80;
  bool is_connect = false;
  bool use_upstream_proxy = false;
  char direct_ip[INET_ADDRSTRLEN] = "";
  int upstream_fd = -1;
  uint8_t upstream_extra[512];
  size_t upstream_extra_len = 0;
  int64_t start_ms = now_ms();
  uint64_t tx = 0, rx = 0;

  set_tcp_nodelay(client_fd);

  if(recv_http_headers(client_fd, req_buf, sizeof(req_buf), 10000, &hdr_len,
                       &total_len) != 0) {
    goto cleanup;
  }

  if(sscanf((const char *)req_buf, "%15s %2047s %15s", method, raw_target,
            version) != 3) {
    send_http_error(client_fd, "400 Bad Request");
    goto cleanup;
  }

  is_connect = (strcasecmp(method, "CONNECT") == 0);

  if(is_connect) {
    if(parse_host_port(raw_target, host, sizeof(host), &port, 443) != 0) {
      send_http_error(client_fd, "400 Bad Request");
      goto cleanup;
    }
  } else {
    if(!strncasecmp(raw_target, "http://", 7)) {
      const char *hp = raw_target + 7;
      size_t hplen = strcspn(hp, "/?#");
      const char *rest = hp + hplen;
      char hostport[MAX_DOMAIN_LEN + 16];
      if(hplen >= sizeof(hostport)) {
        hplen = sizeof(hostport) - 1;
      }
      memcpy(hostport, hp, hplen);
      hostport[hplen] = '\0';
      if(*rest == '/') {
        snprintf(origin_path, sizeof(origin_path), "%s", rest);
      } else if(*rest == '?') {
        snprintf(origin_path, sizeof(origin_path), "/%s", rest);
      } else {
        snprintf(origin_path, sizeof(origin_path), "/");
      }
      if(parse_host_port(hostport, host, sizeof(host), &port, 80) != 0) {
        send_http_error(client_fd, "400 Bad Request");
        goto cleanup;
      }
    } else {
      char host_hdr[MAX_DOMAIN_LEN + 16] = "";
      if(!extract_header_value((const char *)req_buf, hdr_len, "Host", host_hdr,
                               sizeof(host_hdr)) ||
         parse_host_port(host_hdr, host, sizeof(host), &port, 80) != 0) {
        send_http_error(client_fd, "400 Bad Request");
        goto cleanup;
      }
      if(raw_target[0] == '/') {
        snprintf(origin_path, sizeof(origin_path), "%s", raw_target);
      } else {
        snprintf(origin_path, sizeof(origin_path), "/%s", raw_target);
      }
    }

    if(port == 80) {
      snprintf(absolute_url, sizeof(absolute_url), "http://%s%s", host,
               origin_path);
    } else {
      snprintf(absolute_url, sizeof(absolute_url), "http://%s:%u%s", host, port,
               origin_path);
    }
  }

  normalize_domain(host, norm_host, sizeof(norm_host));

  /* 1. Strict rule priority: [exceptions] ALWAYS beats [overrides] */
  {
    const domain_rule_t *exc = find_matching_exception(cfg, norm_host);
    if(exc != NULL) {
      log_debug("[nanoproxy] PROXY-EXCEPT %s %s:%u matched='%s'\n", method,
                norm_host, port, exc->mask);
    } else {
      const override_rule_t *rule = find_matching_override(cfg, norm_host);
      if(rule != NULL) {
        if(rule->addr.s_addr == 0) {
          log_debug("[nanoproxy] PROXY-BLOCK %s %s:%u mask='%s'\n", method,
                    norm_host, port, rule->mask);
          send_http_error(client_fd, "403 Forbidden");
          goto cleanup;
        }
        snprintf(direct_ip, sizeof(direct_ip), "%s", rule->text);
        log_debug("[nanoproxy] PROXY-OVERRIDE %s %s:%u -> %s\n", method,
                  norm_host, port, direct_ip);
      }
    }
  }

  /* 2. Decide DIRECT vs UPSTREAM PROXY */
  const char *route_via = "direct";
  if(direct_ip[0] != '\0') {
    use_upstream_proxy = false;
  } else if((cfg->bypass_lan && is_private_or_loopback_host(norm_host)) ||
            find_matching_bypass(cfg, norm_host) != NULL) {
    use_upstream_proxy = false;
  } else if(cfg->proxy_upstream_count > 0) {
    use_upstream_proxy = true;
  } else {
    use_upstream_proxy = false;
  }

  /* 3. Establish upstream connection */
  if(use_upstream_proxy) {
    for(size_t i = 0; i < cfg->proxy_upstream_count; ++i) {
      const proxy_upstream_t *pu = &cfg->proxy_upstreams[i];
      int fd = connect_tcp_ipv4_timeout(pu->addr, pu->port,
                                        cfg->proxy_timeout_ms);
      if(fd < 0) {
        continue;
      }
      if(is_connect) {
        if(http_connect_tunnel(fd, host, port, cfg->proxy_timeout_ms,
                               upstream_extra, sizeof(upstream_extra),
                               &upstream_extra_len) != 0) {
          close(fd);
          continue;
        }
      }
      upstream_fd = fd;
      route_via = pu->text;
      break;
    }

    if(upstream_fd < 0) {
      log_printf("[nanoproxy] PROXY-FAIL %s %s:%u (all upstream proxies failed)\n",
                 method, norm_host, port);
      send_http_error(client_fd, "502 Bad Gateway");
      goto cleanup;
    }

    if(is_connect) {
      static const char k_ok[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
      if(send_all_timeout(client_fd, (const uint8_t *)k_ok, sizeof(k_ok) - 1,
                          5000) != 0) {
        goto cleanup;
      }
    } else {
      if(send_rewritten_http_request(upstream_fd, method, absolute_url,
                                     (const char *)req_buf, hdr_len, true,
                                     cfg->proxy_timeout_ms) != 0) {
        send_http_error(client_fd, "502 Bad Gateway");
        goto cleanup;
      }
    }
  } else {
    const char *dial_host = direct_ip[0] ? direct_ip : host;
    upstream_fd = connect_direct_host(dial_host, port, cfg->proxy_timeout_ms);
    if(upstream_fd < 0) {
      log_printf("[nanoproxy] PROXY-DIRECT-FAIL %s %s:%u\n", method, dial_host,
                 port);
      send_http_error(client_fd, "502 Bad Gateway");
      goto cleanup;
    }

    if(is_connect) {
      static const char k_ok[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
      if(send_all_timeout(client_fd, (const uint8_t *)k_ok, sizeof(k_ok) - 1,
                          5000) != 0) {
        goto cleanup;
      }
    } else {
      if(send_rewritten_http_request(upstream_fd, method, origin_path,
                                     (const char *)req_buf, hdr_len, false,
                                     cfg->proxy_timeout_ms) != 0) {
        send_http_error(client_fd, "502 Bad Gateway");
        goto cleanup;
      }
    }
  }

  /* 4. Flush any buffered tail bytes from initial reads */
  if(total_len > hdr_len) {
    if(send_all_timeout(upstream_fd, req_buf + hdr_len, total_len - hdr_len,
                        10000) != 0) {
      goto cleanup;
    }
    tx += (uint64_t)(total_len - hdr_len);
  }
  if(upstream_extra_len > 0) {
    if(send_all_timeout(client_fd, upstream_extra, upstream_extra_len, 10000) !=
       0) {
      goto cleanup;
    }
    rx += (uint64_t)upstream_extra_len;
  }

  /* 5. Bidirectional TCP relay */
  {
    uint64_t rtx = 0, rrx = 0;
    relay_streams(client_fd, upstream_fd, &rtx, &rrx);
    tx += rtx;
    rx += rrx;
  }

  log_debug("[nanoproxy] PROXY %s %s:%u via=%s tx=%llu rx=%llu (%lldms)\n",
            method, norm_host, port, route_via, (unsigned long long)tx,
            (unsigned long long)rx, (long long)(now_ms() - start_ms));

cleanup:
  if(upstream_fd >= 0) {
    close(upstream_fd);
  }
  close(client_fd);
  free(job);

  pthread_mutex_lock(&g_worker_mutex);
  --g_active_proxy_workers;
  pthread_mutex_unlock(&g_worker_mutex);
  return NULL;
}

/* Extract TLS SNI hostname from a TLS ClientHello record without decrypting */
static int
tls_extract_sni(const uint8_t *buf, size_t len, char *out, size_t out_cap) {
  size_t pos;
  size_t ext_end;

  if(len < 44 || buf[0] != 0x16 || buf[5] != 0x01) {
    return -1;
  }

  /* Skip record hdr (5) + handshake hdr (4) + version (2) + random (32) = 43 */
  pos = 43;
  if(pos >= len) {
    return -1;
  }

  /* Session ID */
  uint8_t sid_len = buf[pos++];
  if(pos + sid_len + 2 > len) {
    return -1;
  }
  pos += sid_len;

  /* Cipher Suites */
  uint16_t cs_len = read_u16(&buf[pos]);
  pos += 2;
  if(pos + cs_len + 1 > len) {
    return -1;
  }
  pos += cs_len;

  /* Compression Methods */
  uint8_t cm_len = buf[pos++];
  if(pos + cm_len + 2 > len) {
    return -1;
  }
  pos += cm_len;

  /* Extensions */
  uint16_t ext_total = read_u16(&buf[pos]);
  pos += 2;
  ext_end = pos + ext_total;
  if(ext_end > len) {
    ext_end = len;
  }

  while(pos + 4 <= ext_end) {
    uint16_t ext_type = read_u16(&buf[pos]);
    uint16_t ext_len = read_u16(&buf[pos + 2]);
    pos += 4;
    if(pos + ext_len > ext_end) {
      break;
    }
    if(ext_type == 0x0000 && ext_len >= 5) {
      uint8_t name_type = buf[pos + 2];
      uint16_t name_len = read_u16(&buf[pos + 3]);
      if(name_type == 0x00 && (size_t)5 + name_len <= ext_len && name_len > 0 &&
         name_len < out_cap) {
        memcpy(out, &buf[pos + 5], name_len);
        out[name_len] = '\0';
        return 0;
      }
    }
    pos += ext_len;
  }
  return -1;
}

static void *
transparent_worker_thread(void *arg) {
  proxy_job_t *job = (proxy_job_t *)arg;
  const app_config_t *cfg = job->cfg;
  int client_fd = job->client_fd;
  bool is_tls = job->is_tls;
  const char *tag = is_tls ? "SNI" : "HTTP80";
  uint8_t init_buf[MAX_HTTP_HEADER];
  size_t init_len = 0;
  char host[MAX_DOMAIN_LEN] = "";
  char norm_host[MAX_DOMAIN_LEN] = "";
  uint16_t target_port = is_tls ? 443 : 80;
  int upstream_fd = -1;
  uint8_t upstream_extra[512];
  size_t upstream_extra_len = 0;
  int64_t start_ms = now_ms();
  uint64_t tx = 0, rx = 0;

  set_tcp_nodelay(client_fd);

  if(is_tls) {
    /* Read TLS ClientHello record (at least 5-byte header + record payload) */
    int64_t deadline = now_ms() + 5000;
    size_t want = 5;
    while(init_len < want && init_len < sizeof(init_buf)) {
      int64_t rem = deadline - now_ms();
      struct pollfd pfd;
      ssize_t n;
      if(rem <= 0) {
        goto cleanup;
      }
      pfd.fd = client_fd;
      pfd.events = POLLIN;
      pfd.revents = 0;
      if(poll(&pfd, 1, (int)rem) <= 0) {
        goto cleanup;
      }
      n = recv(client_fd, init_buf + init_len, sizeof(init_buf) - init_len, 0);
      if(n <= 0) {
        goto cleanup;
      }
      init_len += (size_t)n;
      if(init_len >= 5 && want == 5) {
        if(init_buf[0] != 0x16) {
          goto cleanup;
        }
        size_t rec_len = (size_t)read_u16(&init_buf[3]) + 5;
        want = rec_len < sizeof(init_buf) ? rec_len : sizeof(init_buf);
      }
    }
    if(tls_extract_sni(init_buf, init_len, host, sizeof(host)) != 0) {
      log_debug("[nanoproxy] %s-NO-SNI (len=%zu)\n", tag, init_len);
      goto cleanup;
    }
  } else {
    size_t hdr_len = 0;
    char host_hdr[MAX_DOMAIN_LEN + 16] = "";
    if(recv_http_headers(client_fd, init_buf, sizeof(init_buf), 5000, &hdr_len,
                         &init_len) != 0) {
      goto cleanup;
    }
    if(!extract_header_value((const char *)init_buf, hdr_len, "Host", host_hdr,
                             sizeof(host_hdr)) ||
       parse_host_port(host_hdr, host, sizeof(host), &target_port, 80) != 0) {
      send_http_error(client_fd, "400 Bad Request");
      goto cleanup;
    }
  }

  normalize_domain(host, norm_host, sizeof(norm_host));

  /* Strict rule priority: [exceptions] > [overrides] */
  char direct_ip[INET_ADDRSTRLEN] = "";
  bool use_upstream_proxy = true;
  if(find_matching_exception(cfg, norm_host) == NULL) {
    const override_rule_t *rule = find_matching_override(cfg, norm_host);
    if(rule != NULL) {
      if(rule->addr.s_addr == 0) {
        log_debug("[nanoproxy] %s-BLOCK %s:%u mask='%s'\n", tag, norm_host,
                  target_port, rule->mask);
        if(!is_tls) {
          send_http_error(client_fd, "403 Forbidden");
        }
        goto cleanup;
      }
      snprintf(direct_ip, sizeof(direct_ip), "%s", rule->text);
      use_upstream_proxy = false;
    }
  }

  if(use_upstream_proxy &&
     ((cfg->bypass_lan && is_private_or_loopback_host(norm_host)) ||
      find_matching_bypass(cfg, norm_host) != NULL)) {
    use_upstream_proxy = false;
  }

  /* Tunnel through upstream Clash HTTP proxy or connect direct on bypass/override */
  const char *used_proxy = "direct";
  if(use_upstream_proxy) {
    for(size_t i = 0; i < cfg->proxy_upstream_count; ++i) {
      const proxy_upstream_t *pu = &cfg->proxy_upstreams[i];
      int fd = connect_tcp_ipv4_timeout(pu->addr, pu->port,
                                        cfg->proxy_timeout_ms);
      if(fd < 0) {
        continue;
      }
      if(http_connect_tunnel(fd, host, target_port, cfg->proxy_timeout_ms,
                             upstream_extra, sizeof(upstream_extra),
                             &upstream_extra_len) != 0) {
        close(fd);
        continue;
      }
      upstream_fd = fd;
      used_proxy = pu->text;
      break;
    }
  } else {
    const char *target_host = direct_ip[0] != '\0' ? direct_ip : host;
    upstream_fd = connect_direct_host(target_host, target_port,
                                      cfg->proxy_timeout_ms);
    if(upstream_fd >= 0 && direct_ip[0] != '\0') {
      used_proxy = direct_ip;
    }
  }

  if(upstream_fd < 0) {
    log_printf("[nanoproxy] %s-FAIL %s:%u (%s)\n", tag, norm_host, target_port,
               use_upstream_proxy ? "all upstream proxies failed"
                                  : "direct connect failed");
    goto cleanup;
  }

  /* Replay initial ClientHello / HTTP request bytes verbatim */
  if(send_all_timeout(upstream_fd, init_buf, init_len, 10000) != 0) {
    goto cleanup;
  }
  tx += (uint64_t)init_len;

  if(upstream_extra_len > 0) {
    if(send_all_timeout(client_fd, upstream_extra, upstream_extra_len, 10000) !=
       0) {
      goto cleanup;
    }
    rx += (uint64_t)upstream_extra_len;
  }

  {
    uint64_t rtx = 0, rrx = 0;
    relay_streams(client_fd, upstream_fd, &rtx, &rrx);
    tx += rtx;
    rx += rrx;
  }

  log_debug("[nanoproxy] %s %s:%u via=%s tx=%llu rx=%llu (%lldms)\n", tag,
            norm_host, target_port, used_proxy, (unsigned long long)tx,
            (unsigned long long)rx, (long long)(now_ms() - start_ms));

cleanup:
  if(upstream_fd >= 0) {
    close(upstream_fd);
  }
  close(client_fd);
  free(job);

  pthread_mutex_lock(&g_worker_mutex);
  --g_active_proxy_workers;
  pthread_cond_broadcast(&g_worker_cond);
  pthread_mutex_unlock(&g_worker_mutex);
  return NULL;
}

static void
handle_tcp_accept(const app_config_t *cfg, int listen_fd, bool is_transparent,
                  bool is_tls) {
  struct sockaddr_storage client_addr;
  socklen_t client_len = sizeof(client_addr);
  int cfd = accept(listen_fd, (struct sockaddr *)&client_addr, &client_len);

  if(cfd < 0) {
    return;
  }

  pthread_mutex_lock(&g_worker_mutex);
  if(g_active_proxy_workers >= MAX_PROXY_WORKERS) {
    pthread_mutex_unlock(&g_worker_mutex);
    if(!is_tls) {
      static const char k_busy[] =
          "HTTP/1.1 503 Service Unavailable\r\n"
          "Content-Length: 0\r\n"
          "Connection: close\r\n\r\n";
      (void)send_all_timeout(cfd, (const uint8_t *)k_busy,
                             sizeof(k_busy) - 1, 200);
    }
    close(cfd);
    return;
  }
  ++g_active_proxy_workers;
  pthread_mutex_unlock(&g_worker_mutex);

  proxy_job_t *job = calloc(1, sizeof(*job));
  if(job == NULL) {
    close(cfd);
    pthread_mutex_lock(&g_worker_mutex);
    --g_active_proxy_workers;
    pthread_mutex_unlock(&g_worker_mutex);
    return;
  }
  job->cfg = cfg;
  job->client_fd = cfd;
  job->client_addr = client_addr;
  job->is_transparent = is_transparent;
  job->is_tls = is_tls;

  pthread_attr_t attr;
  pthread_t tid;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  pthread_attr_setstacksize(&attr, WORKER_STACK_SIZE);
  if(pthread_create(&tid, &attr,
                    is_transparent ? transparent_worker_thread
                                   : proxy_worker_thread,
                    job) != 0) {
    close(cfd);
    free(job);
    pthread_mutex_lock(&g_worker_mutex);
    --g_active_proxy_workers;
    pthread_mutex_unlock(&g_worker_mutex);
  }
  pthread_attr_destroy(&attr);
}

/* ============================================================================
 * Server Listeners & Main Event Loop
 * ============================================================================ */

static void
init_listener(server_listener_t *l, int family, int socktype, const char *name,
              bool retry) {
  l->fd = -1;
  l->family = family;
  l->socktype = socktype;
  l->name = name;
  l->retry_enabled = retry;
  l->retry_at_ms = 0;
}

static void
invalidate_listener(server_listener_t *l, size_t idx) {
  if(l->fd >= 0) {
    close(l->fd);
    l->fd = -1;
  }
  if(idx == LISTENER_SNI_IPV4) {
    g_sni_active = 0;
  }
  l->retry_at_ms = now_ms() + LISTENER_RETRY_MS;
}

static int
open_dns_v4(const app_config_t *cfg) {
  struct sockaddr_in sin;
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  int reuse = 1;

  if(fd < 0) {
    log_errno("socket(dns-v4)");
    return -1;
  }
  (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
  memset(&sin, 0, sizeof(sin));
  sin.sin_family = AF_INET;
  sin.sin_port = htons(cfg->dns_port);
  sin.sin_addr = cfg->bind_addr;
  if(bind(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
    static int64_t last_err_ms = 0;
    int64_t now = now_ms();
    if(last_err_ms == 0 || now - last_err_ms >= 30000) {
      log_printf("[nanoproxy] bind DNS %s:%u failed: %s\n", cfg->bind_text,
                 cfg->dns_port, strerror(errno));
      last_err_ms = now;
    }
    close(fd);
    return -1;
  }
  return fd;
}

static int
open_dns_v6(const app_config_t *cfg) {
  struct sockaddr_in6 sin6;
  int fd;
  int reuse = 1;

  if(!cfg->bind6_enabled) {
    return -1;
  }
  fd = socket(AF_INET6, SOCK_DGRAM, 0);
  if(fd < 0) {
    return -1;
  }
  (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#ifdef IPV6_V6ONLY
  (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &reuse, sizeof(reuse));
#endif
  memset(&sin6, 0, sizeof(sin6));
  sin6.sin6_family = AF_INET6;
  sin6.sin6_port = htons(cfg->dns_port);
  sin6.sin6_addr = cfg->bind6_addr;
  if(bind(fd, (struct sockaddr *)&sin6, sizeof(sin6)) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static int
open_tcp_v4(const app_config_t *cfg, uint16_t port, const char *label) {
  struct sockaddr_in sin;
  int fd;
  int reuse = 1;

  fd = socket(AF_INET, SOCK_STREAM, 0);
  if(fd < 0) {
    log_errno(label);
    return -1;
  }
  (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
  memset(&sin, 0, sizeof(sin));
  sin.sin_family = AF_INET;
  sin.sin_port = htons(port);
  sin.sin_addr = cfg->bind_addr;
  if(bind(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
    log_printf("[nanoproxy] bind %s %s:%u failed: %s\n", label, cfg->bind_text,
               port, strerror(errno));
    close(fd);
    return -1;
  }
  if(listen(fd, 64) != 0) {
    log_errno(label);
    close(fd);
    return -1;
  }
  return fd;
}

static int
open_listener(const app_config_t *cfg, server_listener_t *l, size_t idx) {
  int fd = -1;
  if(idx == LISTENER_DNS_IPV4) {
    fd = open_dns_v4(cfg);
  } else if(idx == LISTENER_DNS_IPV6) {
    fd = open_dns_v6(cfg);
  } else if(idx == LISTENER_PROXY_IPV4) {
    if(cfg->proxy_enabled && cfg->proxy_upstream_count > 0) {
      fd = open_tcp_v4(cfg, cfg->proxy_port, "Proxy");
    }
  } else if(idx == LISTENER_SNI_IPV4) {
    if(cfg->proxy_enabled && cfg->transparent_sni &&
       cfg->proxy_upstream_count > 0) {
      fd = open_tcp_v4(cfg, cfg->sni_port, "SNI-443");
    }
  } else if(idx == LISTENER_HTTP_IPV4) {
    if(cfg->proxy_enabled && cfg->transparent_sni &&
       cfg->proxy_upstream_count > 0) {
      fd = open_tcp_v4(cfg, cfg->http_port, "HTTP-80");
    }
  }
  if(fd < 0) {
    if(l->retry_enabled) {
      l->retry_at_ms = now_ms() + LISTENER_RETRY_MS;
    }
    return -1;
  }
  l->fd = fd;
  l->retry_at_ms = 0;
  if(idx == LISTENER_SNI_IPV4) {
    g_sni_active = 1;
  }
  return 0;
}

static void
on_signal(int signo) {
  (void)signo;
  g_running = 0;
}

int
main(int argc, char **argv) {
  app_config_t cfg;
  server_listener_t listeners[LISTENER_COUNT];
  const char *config_path = CONFIG_PATH;

#if defined(PLATFORM_HOST)
  if(argc > 1 && argv[1] != NULL && argv[1][0] != '\0') {
    config_path = argv[1];
  }
#else
  (void)argc;
  (void)argv;
#endif

#if defined(PLATFORM_PS5)
  (void)syscall(SYS_thr_set_name, -1, PAYLOAD_EXEC_NAME);
#endif

  signal(SIGINT, on_signal);
  signal(SIGTERM, on_signal);
  signal(SIGPIPE, SIG_IGN);

  /* Remove any legacy .pid file; never create one */
  (void)unlink(LEGACY_PID_PATH);

  /* Elevate privileges and init net BEFORE killing old instances on PS5 */
  if(elevate_privileges() != 0) {
    return EXIT_FAILURE;
  }
  if(net_init() != 0) {
    return EXIT_FAILURE;
  }

#if !defined(PLATFORM_HOST)
  (void)ensure_runtime_dir_exists(DATA_DIR);
  {
    struct stat st;
    if(stat(CONFIG_PATH, &st) == 0) {
      config_path = CONFIG_PATH;
    } else if(stat(LEGACY_LOCAL_NANODNS_CONFIG_PATH, &st) == 0) {
      config_path = LEGACY_LOCAL_NANODNS_CONFIG_PATH;
    } else if(stat(LEGACY_NANODNS_CONFIG_PATH, &st) == 0) {
      config_path = LEGACY_NANODNS_CONFIG_PATH;
    } else {
      (void)ensure_default_config_exists(CONFIG_PATH);
      config_path = CONFIG_PATH;
    }
  }
#endif

  if(load_config(config_path, &cfg) != 0) {
    config_set_defaults(&cfg);
    config_apply_builtin_upstreams(&cfg);
    config_apply_builtin_proxy_dns(&cfg);
    config_apply_builtin_overrides(&cfg);
    config_apply_builtin_exceptions(&cfg);
  }

  (void)logger_init(&cfg);
  log_printf("============================================================\n");
  log_printf("%s v%s (Build %s)\n", APP_NAME, APP_VERSION, APP_BUILD_ID);
  log_printf("============================================================\n");

#if defined(PLATFORM_PS5)
  terminate_all_conflicting_daemons();
#endif

  for(size_t i = 0; i < cfg.warning_count; ++i) {
    log_printf("%s", cfg.warnings[i].text);
  }
  log_printf("[nanoproxy] config: %s\n", config_path);
  log_printf("[nanoproxy] bind=%s dns=%u proxy=%u sni=%u http=%u transparent_sni=%d dns_via_proxy=%d bypass_lan=%d\n",
             cfg.bind_text, cfg.dns_port, cfg.proxy_port, cfg.sni_port,
             cfg.http_port, cfg.transparent_sni, cfg.dns_via_proxy,
             cfg.bypass_lan);
  log_printf("[nanoproxy] loaded: %zu proxy(s), %zu proxy_dns, %zu upstream(s), %zu override(s), %zu exception(s), %zu bypass(s)\n",
             cfg.proxy_upstream_count, cfg.proxy_dns_count, cfg.upstream_count,
             cfg.rule_count, cfg.exception_count, cfg.bypass_count);

  for(size_t i = 0; i < cfg.proxy_upstream_count; ++i) {
    log_printf("[nanoproxy] proxy[%zu] = %s\n", i, cfg.proxy_upstreams[i].text);
  }
  for(size_t i = 0; i < cfg.proxy_dns_count; ++i) {
    log_printf("[nanoproxy] proxy_dns[%zu] = %s:53\n", i,
               cfg.proxy_dns[i].text);
  }

  bool proxy_active = cfg.proxy_enabled != 0 && cfg.proxy_upstream_count > 0;
  bool sni_active = proxy_active && cfg.transparent_sni != 0;

  init_listener(&listeners[LISTENER_DNS_IPV4], AF_INET, SOCK_DGRAM, "DNS-IPv4",
                true);
  init_listener(&listeners[LISTENER_DNS_IPV6], AF_INET6, SOCK_DGRAM, "DNS-IPv6",
                cfg.bind6_enabled);
  init_listener(&listeners[LISTENER_PROXY_IPV4], AF_INET, SOCK_STREAM,
                "Proxy-IPv4", proxy_active);
  init_listener(&listeners[LISTENER_SNI_IPV4], AF_INET, SOCK_STREAM, "SNI-443",
                sni_active);
  init_listener(&listeners[LISTENER_HTTP_IPV4], AF_INET, SOCK_STREAM, "HTTP-80",
                sni_active);

  for(size_t i = 0; i < LISTENER_COUNT; ++i) {
    if(open_listener(&cfg, &listeners[i], i) == 0) {
      if(i == LISTENER_DNS_IPV4) {
        log_printf("[nanoproxy] DNS listening on %s:%u (UDP)\n", cfg.bind_text,
                   cfg.dns_port);
      } else if(i == LISTENER_DNS_IPV6) {
        log_printf("[nanoproxy] DNS listening on [%s]:%u (UDP)\n",
                   cfg.bind6_text, cfg.dns_port);
      } else if(i == LISTENER_PROXY_IPV4) {
        log_printf("[nanoproxy] Proxy listening on %s:%u (TCP)\n",
                   cfg.bind_text, cfg.proxy_port);
      } else if(i == LISTENER_SNI_IPV4) {
        log_printf("[nanoproxy] Transparent SNI listening on %s:%u (TCP)\n",
                   cfg.bind_text, cfg.sni_port);
      } else if(i == LISTENER_HTTP_IPV4) {
        log_printf("[nanoproxy] Transparent HTTP listening on %s:%u (TCP)\n",
                   cfg.bind_text, cfg.http_port);
      }
    }
  }

  if(listeners[LISTENER_DNS_IPV4].fd < 0 &&
     listeners[LISTENER_PROXY_IPV4].fd < 0) {
    log_printf("[nanoproxy] fatal: no listeners could be opened\n");
    net_fini();
    logger_fini();
    return EXIT_FAILURE;
  }

  if(!cfg.quiet_enabled) {
    send_startup_notification(&cfg, listeners[LISTENER_DNS_IPV4].fd >= 0,
                              listeners[LISTENER_PROXY_IPV4].fd >= 0);
  }

  while(g_running) {
    struct pollfd pfds[LISTENER_COUNT];
    size_t idx_map[LISTENER_COUNT];
    nfds_t nfds = 0;
    int64_t now = now_ms();
    int rc;

    for(size_t i = 0; i < LISTENER_COUNT; ++i) {
      if(listeners[i].fd < 0 && listeners[i].retry_enabled &&
         now >= listeners[i].retry_at_ms) {
        if(open_listener(&cfg, &listeners[i], i) == 0) {
          log_printf("[nanoproxy] restored listener %s\n", listeners[i].name);
        }
      }
      if(listeners[i].fd >= 0) {
        idx_map[nfds] = i;
        pfds[nfds].fd = listeners[i].fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        ++nfds;
      }
    }

    if(nfds == 0) {
      sleep(1);
      continue;
    }

    rc = poll(pfds, nfds, 1000);
    if(rc <= 0) {
      continue;
    }

    for(nfds_t i = 0; i < nfds; ++i) {
      size_t li = idx_map[i];
      if(pfds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) {
        log_printf("[nanoproxy] listener %s error 0x%x, reopening\n",
                   listeners[li].name, pfds[i].revents);
        invalidate_listener(&listeners[li], li);
        continue;
      }
      if((pfds[i].revents & POLLIN) == 0) {
        continue;
      }

      if(li == LISTENER_PROXY_IPV4) {
        handle_tcp_accept(&cfg, listeners[li].fd, false, false);
      } else if(li == LISTENER_SNI_IPV4) {
        handle_tcp_accept(&cfg, listeners[li].fd, true, true);
      } else if(li == LISTENER_HTTP_IPV4) {
        handle_tcp_accept(&cfg, listeners[li].fd, true, false);
      } else {
        uint8_t pkt[MAX_DNS_PACKET];
        struct sockaddr_storage caddr;
        socklen_t clen = sizeof(caddr);
        ssize_t n = recvfrom(listeners[li].fd, pkt, sizeof(pkt), 0,
                             (struct sockaddr *)&caddr, &clen);
        if(n > 0) {
          handle_dns_packet(&cfg, listeners[li].fd, pkt, (size_t)n,
                            (const struct sockaddr *)&caddr, clen);
        }
      }
    }
  }

  log_printf("[nanoproxy] shutting down\n");
  for(size_t i = 0; i < LISTENER_COUNT; ++i) {
    invalidate_listener(&listeners[i], i);
  }
  pthread_mutex_lock(&g_worker_mutex);
  {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 3;
    while(g_active_dns_workers > 0 || g_active_proxy_workers > 0) {
      if(pthread_cond_timedwait(&g_worker_cond, &g_worker_mutex, &ts) ==
         ETIMEDOUT) {
        break;
      }
    }
  }
  pthread_mutex_unlock(&g_worker_mutex);
  net_fini();
  logger_fini();
  return 0;
}
