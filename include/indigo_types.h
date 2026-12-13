/*Copyright (c) 2026 Lolos Konstantinos

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

#ifndef INDIGO_TYPES_H
#define INDIGO_TYPES_H

#ifdef __cplusplus
#define restrict __restrict
extern "C" {
#endif

#include "ducktable.h"
#include "goosetable.h"

#include <sodium/crypto_kem.h>
#include <sodium/utils.h>
#include <sys/stat.h>
#include <sys/types.h>
#ifdef _WIN32
#include <winsock2.h>
#define NAME_MAX MAX_PATH
#else
#include <limits.h>
#include <netinet/ip.h>
#include <string.h>
#include <sys/socket.h>
#endif
#include <sodium/crypto_aead_xchacha20poly1305.h>
#include <sodium/crypto_sign.h>
#include <stdint.h>
#include <stdio.h>
#include <stdalign.h>
#include <set.h>

/*GLOBAL DEFINITIONS*/
#define FORCE_INLINE inline __attribute__((always_inline))
#define PACKED __attribute__((__packed__))
#define MAX_PSW_LEN 128
#define MAX_USERNAME_LEN 32
#define INDIGO_NONCE_SIZE 32
#define MAX_SEND_REQUEST_COUNT 10

#define ON 1
#define OFF 0

#define INDIGO_CONFIG_DIR "config"
#define INDIGO_CRYPTO_DIR "config/crypto"
#define INDIGO_PSW_DIR "config/crypto/psw"
#define INDIGO_KEY_DIR "config/crypto/key"
#define INDIGO_USER_DIR "config/user"
#define INDIGO_PROGRAM_DATA_DIR "data"
#define INDIGO_SETTINGS_DIR "config/settings"
#define INDIGO_TEMP_DIR "data/temp"
#define INDIGO_SIGN_KEY_FILE_NAME "sign.dat"
#define INDIGO_PSW_HASH_FILE_NAME "psw-hash.txt"
#define INDIGO_PSW_HASH_SETTINGS_FILE "psw-hash-settings.dat"
#define INDIGO_KNOWN_KEYS_FILE_NAME "known-keys.dat" // TODO: use database (sqlite3)
#define INDIGO_USERNAME_FILE_NAME "username.txt"
#define INDIGO_SETTINGS_FILE_NAME "settings.conf"
#define INDIGO_LOG_FILE_NAME "log"

#ifndef INDIGO_PLUGIN_DIR
#define INDIGO_PLUGIN_DIR "plugins"
#endif
#ifndef INDIGO_USER_PLUGIN_DIR
#define INDIGO_USER_PLUGIN_DIR "config/user/plugins"
#endif

// RDSF == RemoteDeviceStateFlag
#define RDSF_UNVERIFIED 0x0001
#define RDSF_VERIFIED 0x0002

// known key status values (can be used in the dev_state_flag)
#define KNOWN_KEY_STATUS_TOO_GOOD 0x0004
#define KNOWN_KEY_STATUS_GOOD 0x0008
#define KNOWN_KEY_STATUS_UNKNOWN 0x0010
#define KNOWN_KEY_STATUS_BAD 0x0020
#define KNOWN_KEY_STATUS_EVIL_AND_SINISTER 0x0040

// packet_number takes this value when the xfp is used to store the file of a file we want to send
#define SESSION_FLAG_CLIENT_FILE 0x0001
#define SESSION_FLAG_ACTIVE      0x0002
#define SESSION_FLAG_UPSTREAM    0x0004


#define PAC_VERSION (1)
#define DISCOVERY_SEND_PERIOD_SEC (10)

#define PAC_DATA_MAX_PAYLOAD_BYTES (1346) //the size of the biggest packet type (signing response)
#define PAC_DATA_BYTES (PAC_DATA_MAX_PAYLOAD_BYTES + crypto_aead_xchacha20poly1305_ietf_ABYTES)
#define PAC_ENCRYPT_OFFSET (offsetof(packet_t, zero))
#define PAC_ENCRYPT_BYTES (PAC_DATA_MAX_PAYLOAD_BYTES + 4)
#define PAC_MIN_BYTES (sizeof(udp_packet_header_t))
#define PAC_MAX_BYTES (sizeof(packet_t))
#define PAC_ALIGNMENT (8)

#define FILE_CHUNK_DATA_BYTES (PAC_DATA_MAX_PAYLOAD_BYTES - 2*sizeof(uint64_t))

// message types
#define MSG_INIT_PACKET 0x01
#define MSG_RESEND 0x02
#define MSG_SIGNING_REQUEST 0x03
#define MSG_SIGNING_RESPONSE 0x04
#define MSG_FILE_SENDING_REQUEST 0x05
#define MSG_FILE_SENDING_RESPONSE 0x06
#define MSG_FILE_CHUNK 0x07
#define MSG_STOP_FILE_TRANSMISSION 0x08
#define MSG_PAUSE_FILE_TRANSMISSION 0x09
#define MSG_CONTINUE_FILE_TRANSMISSION 0x0a
#define MSG_IP_CHANGE 0x0b
#define MSG_KEEP_ALIVE 0x0c
#define MSG_FILE_RECEIVED 0x0d
#define MSG_DISCONNECTING 0x0f
#define MSG_ERR 0xff
// more types may be added

#define MS_UNTIL_DISCONNECT 3000
#define MS_UNTIL_SESSION_TERMINATION 1000
#define MS_UNTIL_SIGN_REQUEST_RESEND 150
#define MS_UNTIL_SIGN_REQUEST_DELETION 400

typedef uint64_t utf8_char_t;

typedef struct range_t {
    uint64_t start;
    uint64_t end;
} range_t;
typedef struct range_node_t {
    range_t r;
    struct range_node_t *next;
} range_node_t;

static FORCE_INLINE int in_range(range_t *r, uint64_t n)
{
    if (n >= r->start && n <= r->end)
        return 1;
    return 0;
}

// the packet that is sent for everything, device discovery, signature
// handshakes, file chunks, etc. it's a little big but since the buffer is at
// the end there is no need to send the whole thing
typedef struct PACKED udp_packet_t {
    uint32_t magic_number;
    unsigned char id[crypto_sign_PUBLICKEYBYTES];
    unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
    int16_t zero;
    unsigned char pac_type;
    unsigned char pac_version;
    unsigned char data[PAC_DATA_BYTES];
} packet_t;

typedef struct PACKED udp_packet_header {
    uint32_t magic_number;
    unsigned char id[crypto_sign_PUBLICKEYBYTES];
    unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
    int16_t zero;
    unsigned char pac_type;
    unsigned char pac_version;
} udp_packet_header_t;

// for device discovery system and queue
typedef struct packet_info_t {
    struct sockaddr_in address;
} packet_info_t;

// the discovery packet format

typedef struct PACKED init_packet_data_t {
    uint64_t timestamp;
    char username[MAX_USERNAME_LEN * sizeof(uint32_t)];
    unsigned char signature[crypto_sign_BYTES];
} init_packet_data_t;
#define PAC_INIT_SIZE (sizeof(udp_packet_header) + sizeof(init_packet_data_t))

typedef struct PACKED signing_request_data_t {
    uint64_t timestamp;
    char username[MAX_USERNAME_LEN * sizeof(uint32_t)];
    unsigned char nonce[INDIGO_NONCE_SIZE];
    unsigned char signature[crypto_sign_BYTES];
} signing_request_data_t;
#define PAC_SIGNING_REQUEST_SIZE (sizeof(udp_packet_header) + sizeof(signing_request_data_t))

typedef struct PACKED signing_response_data_t {
    unsigned char signed_nonce[INDIGO_NONCE_SIZE];
    unsigned char sig_request;
    unsigned char zero; // odd bytes eww
    unsigned char nonce[INDIGO_NONCE_SIZE];
    union {
        unsigned char kem_ct[crypto_kem_CIPHERTEXTBYTES];
        unsigned char kem_pk[crypto_kem_PUBLICKEYBYTES];
    };
    unsigned char signature[crypto_sign_BYTES];
} signing_response_data_t;
#define PAC_SIGNING_RESPONSE_SIZE (sizeof(udp_packet_header) + sizeof(signing_response_data_t))

typedef struct PACKED file_sending_request_data_t {
    uint64_t serial;
    size_t file_size;
    char file_name[NAME_MAX];
} file_sending_request_data_t;
#define PAC_FILE_SENDING_REQUEST_SIZE (sizeof(udp_packet_header) + sizeof(file_sending_request_data_t))

typedef struct PACKED file_sending_response_data_t {
    uint64_t serial;
} file_sending_response_data_t;
#define FILE_SENDING_RESPONSE_SIZE (sizeof(udp_packet_header) + sizeof(file_sending_response_data_t))

typedef struct PACKED file_chunk_data_t {
    uint64_t serial;
    uint64_t chunk_number;
    unsigned char data[FILE_CHUNK_DATA_BYTES];
} file_chunk_data_t;
#define PAC_FILE_CHUNK_SIZE (sizeof(udp_packet_header) + sizeof(file_chunk_data_t))

typedef struct PACKED transmission_control_data_t {
    uint64_t serial;
    range_t range; // used only for resend, otherwise should be 0 and ignored
} transmission_control_data_t;
#define PAC_TRANSMISSION_CONTROL_SIZE (sizeof(udp_packet_header) + sizeof(transmission_control_data_t))

typedef struct fwd_fsr_t {
    struct fwd_fsr_t *next;
    uint64_t timestamp;
    uint64_t serial;
    size_t file_size; // the size of the file in bytes
    char file_name[NAME_MAX + 1];
    uint32_t addr;
    unsigned char id[crypto_sign_PUBLICKEYBYTES];
    char zero[4];
} fwd_fsr_t;

typedef struct fwd_packet_t {
    alignas(8) packet_t packet;
    uint32_t address;
    uint16_t port;
    uint8_t zero[2];
}fwd_packet_t;

typedef struct session_keys_t {
    unsigned char rk[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
    unsigned char tk[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
}session_keys_t;

typedef struct remote_device_t {
    struct timespec timestamp; // the last time the device was seen
    int port;
    uint32_t ip;
    unsigned char peer_pk[crypto_sign_PUBLICKEYBYTES];
    session_keys_t *session_keys;
    char username[MAX_USERNAME_LEN * sizeof(uint32_t)];
    uint32_t dev_state_flag;
    uint32_t fsr_count;
    fwd_fsr_t *fsr_list;
    set_t *fid_set;
} remote_device_t;

typedef struct session_id_t {
    uint64_t serial;
    unsigned char pk[crypto_sign_PUBLICKEYBYTES];
} session_id_t;

typedef struct server_session_t {
    session_id_t session_id;
    struct timespec timestamp;
    struct timespec start_time_realtime;
    struct timespec start_time_monotonic;
    struct timespec end_time_monotonic;
    uint64_t total_packet_count;
    uint64_t packets_writen;
    uint64_t last_chunk;
    FILE *file;
    range_node_t *missing_range_ll;
    size_t bytes_moved;
    uint32_t ip;
    uint32_t status_flags;
} server_session_t;

typedef struct active_file_t {
    uint64_t session_serial;
    size_t file_size;
    size_t bytes_sent;
    uint64_t packet_counter;
    FILE *file;
    struct active_file_t *next;
    struct timespec timestamp;
    struct timespec start_time_realtime;
    struct timespec start_time_monotonic;
    struct timespec end_time_monotonic;
    unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
    char is_completed;
    unsigned char zero[7];
} active_file_t;

typedef struct extended_active_file_t {
    unsigned char *tk;
    session_id_t session_id;
    active_file_t active_file;
    uint32_t ip;
    uint16_t port;
    char zero[2];
}extended_active_file_t;

typedef struct client_session_t {
    unsigned char id [crypto_sign_PUBLICKEYBYTES];
    unsigned char *tk;
    active_file_t *active_files_list;
    active_file_t *last_active_file;
    uint32_t ip;
    uint16_t port;
    uint16_t status_flags;
}client_session_t;


typedef struct sessions_t {
    ducktable_t *recv_sessions;
    goosetable_t *send_sessions;
}sessions_t;

typedef struct known_key_t {
    unsigned char key[crypto_sign_PUBLICKEYBYTES];
    uint64_t status;
} known_key_t;

typedef struct ui_file_t {
    char name[NAME_MAX + 1];
    session_id_t id;
    char direction;
} ui_file_t;

/*inline function definitions*/
static FORCE_INLINE int cmp_rdev(void *s1, void *s2)
{
    return memcmp(((remote_device_t *)s1)->peer_pk, ((remote_device_t *)s2)->peer_pk, crypto_sign_PUBLICKEYBYTES);
}

static FORCE_INLINE void free_rdev(void *rdev)
{
    fwd_fsr_t *next = NULL;
    fwd_fsr_t *curr;
    if (!rdev) return;

    if (((remote_device_t *)rdev)->fid_set) {
        free_set(&((remote_device_t *)rdev)->fid_set);
    }

    if (((remote_device_t *)rdev)->session_keys) {
        sodium_munlock(((remote_device_t *)rdev)->session_keys, sizeof(session_keys_t));
        free(((remote_device_t *)rdev)->session_keys);
    }

    curr = ((remote_device_t *)rdev)->fsr_list;
    while (curr != NULL) {
        next = curr->next;
        free(curr);
        curr = next;
    }
    free(rdev);
}

static FORCE_INLINE int cmp_ui_file(void *s1, void *s2)
{
    return memcmp(&(((ui_file_t *)s1)->id), &(((ui_file_t *)s2)->id), sizeof(session_id_t));
}

static FORCE_INLINE int cmp_session(void *s1, void *s2)
{
    return memcmp(&((server_session_t *)s1)->session_id, &((server_session_t *)s2)->session_id,
                  (sizeof(uint64_t) + crypto_sign_PUBLICKEYBYTES));
}
static FORCE_INLINE void free_session(void *session)
{
    range_node_t *curr;
    range_node_t *next;
    if (!session)
        return;
    if (((server_session_t *)session)->file) {
        fclose(((server_session_t *)session)->file);
    }
    curr = ((server_session_t *)session)->missing_range_ll;
    while (curr != NULL) {
        next = curr->next;
        free(curr);
        curr = next;
    }
    free(session);
}

#define fast_MIN(a,b,bytes) ( (a) + ( ((b) - (a)) & (((b) - (a)) >> ((bytes) * CHAR_BIT - 1)) ) )


//and here we define colors
typedef struct indigo_rgb_color_t{
    unsigned char red;
    unsigned char green;
    unsigned char blue;
    unsigned char zero;
} indigo_rgb_color_t;


inline unsigned char color_get_red(const indigo_rgb_color_t color){
    return color.red;
}
inline unsigned char color_get_green(const indigo_rgb_color_t color){
    return color.green;
}
inline unsigned char color_get_blue(const indigo_rgb_color_t color){
    return color.blue;
}

#define indigo_color_to_QColor(color)   QColor(color_get_red(color),color_get_green(color),color_get_blue(color))


#define INDIGO_COLOR_INDIGO             ((indigo_rgb_color_t){.red = 0x09, .green = 0x1f, .blue = 0x92})
#define INDIGO_COLOR_INDIGO_MEDIUM      ((indigo_rgb_color_t){.red = 0x2c, .green = 0x50, .blue = 0xf2})
#define INDIGO_COLOR_INDIGO_LIGHT       ((indigo_rgb_color_t){.red = 0x45, .green = 0x65, .blue = 0xf3})
#define INDIGO_COLOR_INDIGO_EXTRA_LIGHT ((indigo_rgb_color_t){.red = 0x9a, .green = 0xaa, .blue = 0xf9})
#define INDIGO_COLOR_LIGHT_PEACH        ((indigo_rgb_color_t){.red = 0xf2, .green = 0xce, .blue = 0xc1})
#define INDIGO_COLOR_MEDIUM_BLUE        ((indigo_rgb_color_t){.red = 0x2d, .green = 0x7c, .blue = 0xeb})
#define INDIGO_COLOR_DARK_BLUE          ((indigo_rgb_color_t){.red = 0x07, .green = 0x67, .blue = 0xc0})
#define INDIGO_COLOR_TEAL               ((indigo_rgb_color_t){.red = 0x00, .green = 0x91, .blue = 0x85})
#define INDIGO_COLOR_PINK               ((indigo_rgb_color_t){.red = 0xff, .green = 0xaf, .blue = 0xbb})
#define INDIGO_COLOR_LIGHT_MINT         ((indigo_rgb_color_t){.red = 0xad, .green = 0xf2, .blue = 0xd2})
#define INDIGO_COLOR_TERRACOTTA         ((indigo_rgb_color_t){.red = 0xcb, .green = 0x64, .blue = 0x56})
#define INDIGO_COLOR_LIGHT_BROWN        ((indigo_rgb_color_t){.red = 0xb5, .green = 0x76, .blue = 0x65})
#define INDIGO_COLOR_LIGHT_YOLK         ((indigo_rgb_color_t){.red = 0xfa, .green = 0xc2, .blue = 0x7a})
#define INDIGO_COLOR_CHARCOAL           ((indigo_rgb_color_t){.red = 0x16, .green = 0x1a, .blue = 0x22})
#define INDIGO_COLOR_CHARCOAL_LIGHTER   ((indigo_rgb_color_t){.red = 0x2b, .green = 0x33, .blue = 0x42})
#define INDIGO_COLOR_OFF_WHITE          ((indigo_rgb_color_t){.red = 0xe2, .green = 0xe8, .blue = 0xf0})
#define INDIGO_COLOR_PYRROLE_RED        ((indigo_rgb_color_t){.red = 0xfe, .green = 0x36, .blue = 0x1e})







#ifdef __cplusplus
}
#endif

#endif // INDIGO_TYPES_H
