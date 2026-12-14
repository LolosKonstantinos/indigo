/*
Copyright (c) 2026 Lolos Konstantinos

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

#ifndef INDIGO_UI_API_H
#define INDIGO_UI_API_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdlib.h>
#include <stdint.h>
#include <sodium.h>

#define MAX_USERNAME_LEN 32

typedef struct {
    uint64_t status;
    struct timespec timestamp; // the last time the device was seen
    int port;
    uint32_t ip;
    unsigned char id[crypto_sign_PUBLICKEYBYTES];
    char username[MAX_USERNAME_LEN * sizeof(uint32_t)];
} indigo_remote_device_t;

typedef struct {
    uint64_t serial;
    size_t file_bytes; // the size of the file in bytes
    char file_name[NAME_MAX + 1];
    unsigned char id[crypto_sign_PUBLICKEYBYTES];
    char username[MAX_USERNAME_LEN * sizeof(uint32_t)];
}indigo_file_send_request_t;

typedef struct {
    unsigned char id[crypto_sign_PUBLICKEYBYTES];
    uint64_t session_serial;
    size_t file_size;
    size_t bytes_sent;
    struct timespec start_time_realtime;
    struct timespec start_time_monotonic;
    struct timespec end_time_monotonic;
    uint32_t ip;
    char is_completed;
    unsigned char zero[3];
} indigo_client_session_t;

typedef struct {
    unsigned char id[crypto_sign_PUBLICKEYBYTES];
    uint64_t session_serial;
    struct timespec timestamp;
    struct timespec start_time_realtime;
    struct timespec start_time_monotonic;
    struct timespec end_time_monotonic;
    uint64_t total_packet_count;
    uint64_t packets_writen;
    size_t bytes_moved;
    uint32_t ip;
    unsigned char zero[4];
} indigo_server_session_t;

int ui_error();

int get_device_info(indigo_remote_device_t **device_array, size_t *device_array_size);
int get_client_session_info(indigo_client_session_t **client_session_array, size_t *client_session_array_size);
int get_server_session_info(indigo_server_session_t **server_session_array, size_t *server_session_array_size);
int get_file_send_request_info(indigo_file_send_request_t **file_send_request_array, size_t *file_send_request_array_size);

size_t get_device_count();
size_t get_client_session_count();
size_t get_server_session_count();
size_t get_file_send_request_count();

int receive_file(unsigned char id[crypto_sign_PUBLICKEYBYTES], uint64_t session_serial);
int register_file_to_send(char *file_path, unsigned char id[crypto_sign_PUBLICKEYBYTES]);
int register_remote_device_status(unsigned char id[crypto_sign_PUBLICKEYBYTES], uint64_t status);
int broadcast_init_packet();
int terminate_indigo();
int send_packet_to_dev(void *data, size_t data_size, unsigned char id[crypto_sign_PUBLICKEYBYTES]);

#ifdef __cplusplus
}
#endif

#endif // INDIGO_UI_API_H
