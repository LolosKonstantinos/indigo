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

#include "ui.h"
#include "indigo_types.h"
#include <config.h>
#include <glib-2.0/glib.h>
#include <glib/gstdio.h>
#include <curses.h>
#include <sodium/crypto_sign.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <wctype.h>
#include <uchar.h>
#include <errno.h>
#include <log.h>
#include <indigo_api/indigo_api.h>

#ifdef _WIN32
#define sleep(t) (Sleep(1000 * t))
#include <winsock2.h>
#endif

#define GREEN   (COLOR_PAIR(1))
#define RED     (COLOR_PAIR(2))
#define YELLOW  (COLOR_PAIR(3))
#define BLUE    (COLOR_PAIR(4))
#define MAGENTA (COLOR_PAIR(5))
#define CYAN    (COLOR_PAIR(6))

#define DOCK_DEVINFO_THRESHOLD 100 //100 columns

#define DEVICE_SCREEN   1
#define REQUEST_SCREEN  2
#define TRANSFER_SCREEN 3
#define CHAT_SCREEN     4
typedef struct ui_context_t {
    WINDOW *main_win;
    WINDOW *top_bar;
    WINDOW *bottom_bar;
    WINDOW *devices_pad;
    WINDOW *devinfo_pad;
    WINDOW *requests_pad;
    WINDOW *transfers_pad;
    indigo_remote_device_t *devices;
    indigo_client_session_t *client_sessions;
    indigo_server_session_t *server_sessions;
    indigo_file_send_request_t *requests;
    size_t device_count;
    size_t request_count;
    size_t client_session_count;
    size_t server_session_count;

    int top_row;
    int selected_row;
    int screen_shown;
} ui_context_t;

void free_ui_context(ui_context_t *ui_context)
{
    if (!ui_context) return;


    delwin(ui_context->top_bar);
    delwin(ui_context->bottom_bar);
    delwin(ui_context->main_win);
    free(ui_context);
}

int get_user_input(WINDOW *win, utf8_char_t *input)
{
    int ret = 0;
    wint_t c = 0;
#ifdef _WIN32
    mbstate_t state = {0};
    *input = 0;
    ret = wget_wch(win, &c);
    if (ret == OK) {
        ret = c16rtomb((char *)input, c, &state);
        switch (ret) {
            case (int)((size_t)(-1)):
                return -1;
            case 0:
                ret = wget_wch(win, &c);
                if (ret == OK) {
                    ret = c16rtomb((char *)input, c, &state);
                    if (ret == ((size_t)(-1)))
                        return -1;
                    else {
                        return OK;
                    }
                }
                else if (ret == KEY_CODE_YES) {
                    *input = c;
                    return KEY_CODE_YES;
                }
                else {
                    return -1;
                }
                break;
            default:
                break;
        }
    }
    else if (ret == KEY_CODE_YES) {
        *input = c;
        return KEY_CODE_YES;
    }
    return -1;
#else
    *input = 0;
    ret = wget_wch(win, &c);
    if (ret == OK) {
        wctomb((char *)input, (wchar_t)c);
        return OK;
    }
    else if (ret == KEY_CODE_YES) {
        *input = c;
        return KEY_CODE_YES;
    }
    return -1;
#endif
}

int pathfinder(char path[PATH_MAX])
{
    utf8_char_t in_char;
    char in_path[PATH_MAX] = {0};
    char *initial_cwd = NULL;
    int in_path_len = 0;
    int ret = 0;
    int64_t lret = 0;
    GDir *curr_dir = NULL;
    GError *err = NULL;
    const char *dir_entry = NULL;
    char *cpath = NULL;
    char *cwd = NULL;
    WINDOW *win;
    WINDOW *win_frame;
    WINDOW *win_text;
    int maxx;
    int maxy;
    int win_c; // this is the visible window width
    int win_r; // this is the visible window height
    const int win_init_c = 120;
    const int win_init_r = 500;
    int x;
    int y;
    int entry_num = 0;
    int win_origin_x = 0;
    int win_origin_y = 0;

    getmaxyx(stdscr, maxy, maxx);
    win_c = maxx - 2;
    win_r = maxy - 5; // we do -3 to make room for the text input
    win = newpad((win_r > win_init_r) ? win_r : win_init_r, (win_c > win_init_c) ? win_c : win_init_c);
    win_frame = newwin(maxy, maxx, 0, 0);

    win_text = newwin(3, win_c, maxy - 4, 1);

    box(win_frame, 0, 0);
    box(win_text, 0, 0);

    wnoutrefresh(win_frame);
    wnoutrefresh(win_text);
    x = 0;
    y = 0;
    wattron(win, COLOR_PAIR(2));
    mvwprintw(win, y, x, "Enter . to select the cwd, or a filename to select the respective file.");
    ++y;
    mvwprintw(win, y, x, "Use ESC (escape) to quit this dialog.");
    ++y;
    wattroff(win, COLOR_PAIR(2));

    keypad(win_text, TRUE);
    curs_set(1);
    cbreak();

    initial_cwd = g_get_current_dir();

    cwd = g_get_current_dir();
    if (cwd) {
        wattron(win, COLOR_PAIR(5));
        mvwprintw(win, y, x, "Current directory: %s", cwd);
        wattroff(win, COLOR_PAIR(5));
        y += 2;
        pnoutrefresh(win, win_origin_y, win_origin_x, 1, 1, maxy - 5, maxx - 2);
        g_free(cwd);
    }
    cwd = NULL;

    curr_dir = g_dir_open(".", 0, &err);
    if (err) {
        // TODO: check error codes
        log_warn("g_dir_open failed: %s", err->message);
        g_clear_error(&err);
        return -1;
    }
    // print the current directory

    dir_entry = g_dir_read_name(curr_dir);
    while (dir_entry) {
        cpath = g_canonicalize_filename(dir_entry, NULL);
        if (!cpath) {
            g_chdir(initial_cwd);
            g_free(initial_cwd);
            g_dir_close(curr_dir);
            g_free(cpath);
            delwin(win);
            delwin(win_frame);
            delwin(win_text);
            log_error("g_canonicalize_filename() failed | return -1");
            return -1;
        }
        ret = g_file_test(cpath, G_FILE_TEST_EXISTS);
        if (ret == 0) {
            g_free(cpath);
            cpath = NULL;
            continue;
        }
        ret = g_file_test(cpath, G_FILE_TEST_IS_DIR);
        if (ret) {
            // if it is a directory print it in blue
            wattron(win, COLOR_PAIR(6) | A_BOLD);
            mvwprintw(win, y, x, "%s", dir_entry);
            wattroff(win, COLOR_PAIR(6) | A_BOLD);
            ++y;
        }
        else {
            // if it is a file or symlink print it in green
            wattron(win, COLOR_PAIR(4) | A_BOLD);
            mvwprintw(win, y, x, "%s", dir_entry);
            wattroff(win, COLOR_PAIR(4) | A_BOLD);
            ++y;
        }
        g_free(cpath);
        cpath = NULL;
        dir_entry = g_dir_read_name(curr_dir);
        ++entry_num;
    }
    g_dir_close(curr_dir);
    pnoutrefresh(win, win_origin_y, win_origin_x, 1, 1, maxy - 5, maxx - 2);
    wmove(win_text, 1, 1);
    doupdate();

    while (1) {
        // get user input
        ret = get_user_input(win_text, &in_char);

        if (ret == OK) {
            if (in_char == '\x1b') {
                // if it is escape we exit
                g_chdir(initial_cwd);
                g_free(initial_cwd);
                memset(path, 0, PATH_MAX);
                delwin(win);
                delwin(win_frame);
                delwin(win_text);
                return 1;
            }
            else if (in_char == '\n' || in_char == '\r') {
                // we support full paths
                // we support relative paths
                // enter goes to the path
                // if the path is "." we select the current path
                // TODO: use tab to autocomplete
                cpath = g_canonicalize_filename(in_path, NULL);
                if (!cpath) {
                    g_chdir(initial_cwd);
                    g_free(initial_cwd);
                    delwin(win);
                    delwin(win_frame);
                    delwin(win_text);
                    log_error("g_canonicalize_filename() failed | return -1");
                    return -1;
                }

                // check if the user entered the current path to select it
                cwd = g_get_current_dir();
                if (strcmp(cwd, cpath) == 0) {
                    g_chdir(initial_cwd);
                    g_free(initial_cwd);
                    g_utf8_strncpy(path, cpath, g_utf8_strlen(cpath, -1));
                    g_free(cwd);
                    g_free(cpath);
                    delwin(win);
                    delwin(win_frame);
                    delwin(win_text);
                    return 0;
                }
                g_free(cwd);

                // check if the file exists
                if (g_file_test(cpath, G_FILE_TEST_EXISTS) == 0) {
                    // either path is a file, or path is invalid.
                    //  the path is not valid or cannot be g_access
                    //  print error and Re-enter
                    wclear(win_text);
                    box(win_text, 0, 0);
                    wattron(win_text, COLOR_PAIR(3));
                    mvwprintw(win_text, 1, 1, "Entered path is not valid or inaccessible! Try again!");
                    wnoutrefresh(win_text);
                    wattroff(win_text, COLOR_PAIR(3));

                    doupdate();
                    in_path_len = 0;
                    memset(in_path, 0, PATH_MAX);
                    g_free(cpath);
                    cpath = NULL;
                    continue;
                }

                if (g_file_test(cpath, G_FILE_TEST_IS_REGULAR)) {
                    // we just select the file
                    g_chdir(initial_cwd);
                    g_free(initial_cwd);
                    g_utf8_strncpy(path, cpath, g_utf8_strlen(cpath, -1));
                    g_free(cpath);
                    delwin(win);
                    delwin(win_frame);
                    delwin(win_text);
                    return 0;
                }
                if (g_chdir(cpath)) {
                    // either path is a file, or path is invalid.
                    //  the path is not valid or cannot be g_access
                    //  print error and Re-enter
                    wclear(win_text);
                    box(win_text, 0, 0);
                    wattron(win_text, COLOR_PAIR(3));
                    mvwprintw(win_text, 1, 1, "Entered path is not valid or inaccessible! Try again!");
                    wrefresh(win_text);
                    wattroff(win_text, COLOR_PAIR(3));

                    in_path_len = 0;
                    memset(in_path, 0, PATH_MAX);
                    g_free(cpath);
                    cpath = NULL;
                    continue;
                }

                g_free(cpath);
                cpath = NULL;

                // print the current directory
                wclear(win);
                win_origin_y = 3;
                x = 1;
                y = 1;
                wattron(win, COLOR_PAIR(2));
                mvwprintw(win, y, x, "Enter . to select the cwd, or a filename to select the respective file.");
                ++y;
                mvwprintw(win, y, x, "Use ESC (escape) to quit this dialog.");
                ++y;
                wattroff(win, COLOR_PAIR(2));

                cwd = g_get_current_dir();
                if (!cwd) {
                    // this is probably a memory error
                    g_chdir(initial_cwd);
                    g_free(initial_cwd);
                    delwin(win);
                    delwin(win_frame);
                    delwin(win_text);
                    log_error("g_get_current_dir() failed | return -1");
                    return -1;
                }
                wattron(win, COLOR_PAIR(5));
                mvwprintw(win, y, x, "Current directory: %s", cwd);
                wattroff(win, COLOR_PAIR(5));
                y += 2;
                g_free(cwd);

                entry_num = 0;
                curr_dir = g_dir_open(".", 0, &err);
                if (err) {
                    // TODO: check error codes, we don't want to print plain errors. error handle better
                    g_printerr("%s", err->message);
                    g_clear_error(&err);
                }
                dir_entry = g_dir_read_name(curr_dir);

                while (dir_entry) {
                    cpath = g_canonicalize_filename(dir_entry, NULL);
                    if (!cpath) {
                        g_chdir(initial_cwd);
                        g_free(initial_cwd);
                        g_dir_close(curr_dir);
                        delwin(win);
                        delwin(win_frame);
                        delwin(win_text);
                        log_error("g_canonicalize_filename() failed | return -1");
                        return -1;
                    }
                    ret = g_file_test(cpath, G_FILE_TEST_EXISTS);
                    if (ret == 0) {
                        g_free(cpath);
                        cpath = NULL;
                        continue;
                    }
                    ret = g_file_test(cpath, G_FILE_TEST_IS_DIR);
                    if (ret) {
                        // if it is a directory print it in blue
                        wattron(win, COLOR_PAIR(6) | A_BOLD);
                        mvwprintw(win, y, x, "%s", dir_entry);
                        wattroff(win, COLOR_PAIR(6) | A_BOLD);
                        ++y;
                    }
                    else {
                        // if it is a file or symlink print it in green
                        wattron(win, COLOR_PAIR(4) | A_BOLD);
                        mvwprintw(win, y, x, "%s", dir_entry);
                        wattroff(win, COLOR_PAIR(4) | A_BOLD);
                        ++y;
                    }
                    g_free(cpath);
                    cpath = NULL;
                    dir_entry = g_dir_read_name(curr_dir);
                    ++entry_num;
                }
                g_dir_close(curr_dir);
                pnoutrefresh(win, win_origin_y, win_origin_x, 1, 1, maxy - 5, maxx - 2);
                werase(win_text);
                box(win_text, 0, 0);
                wmove(win_text, 1, 1);
                wnoutrefresh(win_text);
                in_path_len = 0;
                memset(in_path, 0, PATH_MAX);
            }
            else if (PATH_MAX - strlen(in_path) - 1 > 4) {
                // TODO: validate the character

                strcat(in_path, (char *)&in_char);
                ++in_path_len;
                werase(win_text);
                box(win_text, 0, 0);

                lret = g_utf8_strlen(in_path, PATH_MAX - 1);
                if (lret > (win_c - 2))
                    mvwprintw(win_text, 1, 1, "%s", g_utf8_offset_to_pointer(in_path, lret - win_c + 2));
                else
                    mvwprintw(win_text, 1, 1, "%s", in_path);
                wnoutrefresh(win_text);
            }
        }
        else if (ret == KEY_CODE_YES) {
            switch (in_char) {
                case KEY_BACKSPACE:
                    // delete the last character
                    *((char *)(g_utf8_offset_to_pointer(in_path, g_utf8_strlen(in_path, PATH_MAX) - 1))) = '\0';
                    --in_path_len;
                    werase(win_text);
                    box(win_text, 0, 0);
                    lret = g_utf8_strlen(in_path, PATH_MAX - 1);
                    if (lret > (win_c - 2))
                        mvwprintw(win_text, 1, 1, "%s", g_utf8_offset_to_pointer(in_path, lret - win_c + 2));
                    else
                        mvwprintw(win_text, 1, 1, "%s", in_path);
                    wnoutrefresh(win_text);
                    break;
                case KEY_DC:
                case KEY_LEFT:
                case KEY_RIGHT:
                    break;
                case KEY_UP:
                    if (win_origin_y > 0) {
                        --win_origin_y;
                        pnoutrefresh(win, win_origin_y, win_origin_x, 1, 1, maxy - 5, maxx - 2);
                    }
                    break;
                case KEY_DOWN:
                    if (win_origin_y + win_r <= entry_num + 5) {
                        ++win_origin_y;
                        pnoutrefresh(win, win_origin_y, win_origin_x, 1, 1, maxy - 5, maxx - 2);
                    }
                    break;
                case KEY_RESIZE:
                    // resize the window
                    wclear(win);
                    clear();
                    werase(win_frame);
                    werase(win_text);
                    wnoutrefresh(win_frame);
                    pnoutrefresh(win, win_origin_y, win_origin_x, 1, 1, maxy - 5, maxx - 2);
                    wnoutrefresh(win_text);
                    doupdate();
                    getmaxyx(stdscr, maxy, maxx);
                    win_c = maxx - 2;
                    win_r = maxy - 5; // we do -3 to make room for the text input

                    wresize(win, ((win_r > win_init_r) ? win_r : win_init_r),
                            (win_c > win_init_c) ? win_c : win_init_c);
                    wresize(win_frame, maxy, maxx);
                    wresize(win_text, 3, win_c);

                    mvwin(win_frame, 0, 0);
                    mvwin(win_text, maxy - 4, 1);
                    box(win_frame, 0, 0);
                    box(win_text, 0, 0);
                    wnoutrefresh(win_frame);
                    pnoutrefresh(win, win_origin_y, win_origin_x, 1, 1, maxy - 5, maxx - 2);

                    wmove(win_text, 1, 1);
                    wnoutrefresh(win_text);

                    x = 0;
                    y = 0;
                    mvwprintw(win, y, x, "Enter . to select the cwd, or a filename to select the respective file.");
                    ++y;
                    mvwprintw(win, y, x, "Use ESC (escape) to quit this dialog.");
                    ++y;
                    pnoutrefresh(win, win_origin_y, win_origin_x, 1, 1, maxy - 5, maxx - 2);

                    // print the cwd
                    cwd = g_get_current_dir();
                    if (cwd) {
                        mvwprintw(win, y, x, "Current directory: %s", cwd);
                        y += 2;
                        pnoutrefresh(win, win_origin_y, win_origin_x, 1, 1, maxy - 5, maxx - 2);

                        g_free(cwd);
                    }
                    cwd = NULL;

                    curr_dir = g_dir_open(".", 0, &err);
                    if (err) {
                        // TODO: check error codes, we don't want to print plain errors. error handle better
                        log_warn("g_dir_open failed: %s | return -1", err->message);
                        g_clear_error(&err);
                        return -1;
                    }
                    // print the current directory

                    dir_entry = g_dir_read_name(curr_dir);
                    while (dir_entry) {
                        cpath = g_canonicalize_filename(dir_entry, NULL);
                        if (!cpath) {
                            g_chdir(initial_cwd);
                            g_free(initial_cwd);
                            g_dir_close(curr_dir);
                            delwin(win);
                            delwin(win_frame);
                            delwin(win_text);
                            log_error("g_canonicalize_filename() failed | return -1");
                            return -1;
                        }
                        ret = g_file_test(cpath, G_FILE_TEST_EXISTS);
                        if (ret == 0) {
                            g_free(cpath);
                            cpath = NULL;
                            continue;
                        }
                        ret = g_file_test(cpath, G_FILE_TEST_IS_DIR);
                        if (ret) {
                            // if it is a directory print it in blue
                            wattron(win, COLOR_PAIR(6) | A_BOLD);
                            mvwprintw(win, y, x, "%s", dir_entry);
                            wattroff(win, COLOR_PAIR(6) | A_BOLD);
                            ++y;
                        }
                        else {
                            // if it is a file or symlink print it in green
                            wattron(win, COLOR_PAIR(4) | A_BOLD);
                            mvwprintw(win, y, x, "%s", dir_entry);
                            wattroff(win, COLOR_PAIR(4) | A_BOLD);
                            ++y;
                        }
                        g_free(cpath);
                        cpath = NULL;
                        dir_entry = g_dir_read_name(curr_dir);
                    }
                    g_dir_close(curr_dir);
                    pnoutrefresh(win, win_origin_y, win_origin_x, 1, 1, maxy - 5, maxx - 2);
                    lret = g_utf8_strlen(in_path, PATH_MAX - 1);
                    if (ret > (win_c - 2))
                        mvwprintw(win_text, 1, 1, "%s", g_utf8_offset_to_pointer(in_path, lret - win_c + 2));
                    else
                        mvwprintw(win_text, 1, 1, "%s", in_path);
                    wnoutrefresh(win_text);
                    break;
                default:
                    break;
            }
        }
        else {
            break;
        }
        doupdate();
    }
    g_chdir(initial_cwd);
    g_free(initial_cwd);
    delwin(win);
    delwin(win_frame);
    delwin(win_text);
    log_error("wtf() failed | return -1");
    return -1;
}

static void box_ui(const ui_context_t *ui_ctx)
{
    int maxx;

    maxx = getmaxx(stdscr);

    //do the outer box
    box(ui_ctx->main_win,0,0);

    //do the horizontal lines
    mvwhline(ui_ctx->top_bar,2,1,ACS_HLINE,maxx-2);
    mvwhline(ui_ctx->bottom_bar,0,1,ACS_HLINE,maxx-2);

    //add the left intersection characters
    mvwaddch(ui_ctx->top_bar,2,0,ACS_LTEE);
    mvwaddch(ui_ctx->bottom_bar,0,1,ACS_LTEE);

    //add the right intersection characters
    mvwaddch(ui_ctx->top_bar,2,maxx,ACS_RTEE);
    mvwaddch(ui_ctx->bottom_bar,0,maxx,ACS_RTEE);
}

static void print_device(WINDOW *win, indigo_remote_device_t *dev)
{
    int maxx = getmaxx(stdscr);


    //print the status
    switch (dev->status) {
        case KNOWN_KEY_STATUS_TOO_GOOD:
            wattron(win, GREEN | A_BOLD);
            wprintw(win, "[TRUSTED+]  ");
            wattroff(win, GREEN | A_BOLD);
            break;
        case KNOWN_KEY_STATUS_GOOD:
            wattron(win, GREEN);
            wprintw(win, "[TRUSTED]   ");
            wattroff(win, GREEN);
            break;
        case KNOWN_KEY_STATUS_BAD:
            wattron(win, RED);
            wprintw(win, "[DANGEROUS] ");
            wattroff(win, RED);
            break;
        case KNOWN_KEY_STATUS_EVIL_AND_SINISTER:
            wattron(win, RED | A_BOLD);
            wprintw(win, "[SINISTER]  ");
            wattroff(win, RED | A_BOLD);
            break;
        default:
            wattron(win, YELLOW);
            wprintw(win, "[UNKNOWN]   ");
            wattroff(win, YELLOW);
            break;
    }

    //print device name

    {
        //the username may not be nul terminated if it has max length
        char form[32] = {0};
        size_t username_len = 0;
        sprintf(form, "%%%2ds", MAX_USERNAME_LEN);

        wattron(win, CYAN);
        wprintw(win, form, dev->username);
        wattroff(win, CYAN);

        //print padding
        username_len = g_utf8_strlen(dev->username,MAX_USERNAME_LEN * 4);
        for (size_t i = 0; i < MAX_USERNAME_LEN - username_len; i++) waddch(win, ' ');
    }

    //print ip
    {
        uint32_t ip = ntohl(dev->ip);
        wattron(win, MAGENTA);
        wprintw(win, "%u.%u.%u.%u",*((char *)(&ip) + 0),*((char *)(&ip) + 1),*((char *)(&ip) + 2),*((char *)(&ip) + 3));
        wattroff(win, MAGENTA);
    }
}

static void draw_screen(ui_context_t *ctx)
{
    int maxx, maxy;
    size_t transfer_count;
    getmaxyx(stdscr,maxy,maxx);

    if (maxx < 42 || maxy < 12) {
        clear();
        mvprintw(0,0,"too small.");
        return;
    }

    transfer_count = ctx->server_session_count + ctx->client_session_count;

    //update all sizes

    //update window sizes
    wresize(ctx->main_win,maxy,maxx);

    wresize(ctx->top_bar,3,maxx);
    mvwin(ctx->top_bar,0,0);

    wresize(ctx->bottom_bar,3,maxx);
    mvwin(ctx->bottom_bar,maxy-2,0);

    //update pad sizes
    wresize(ctx->devices_pad,maxy > ctx->device_count? maxy : (int)ctx->device_count ,maxx>16?maxx:16);
    wresize(ctx->devices_pad,16>maxy?16:maxy,maxx);

    wresize(ctx->requests_pad,maxy>ctx->request_count?maxy:(int)ctx->request_count,maxx>16?maxx:16);

    wresize(ctx->transfers_pad,maxy>transfer_count?maxy:(int)transfer_count,maxx>16?maxx:16);

    box_ui(ctx);

    //update the top bar

    //write highlighted indigo
    wattr_on(ctx->top_bar,A_REVERSE,NULL);
    mvwprintw(ctx->top_bar,1,1,"Indigo");
    wattr_off(ctx->top_bar,A_REVERSE,NULL);
    mvwaddch(ctx->top_bar,0,strlen("Indigo") + 2,ACS_TTEE);
    mvwaddch(ctx->top_bar,1,strlen("Indigo") + 2,ACS_VLINE);
    mvwaddch(ctx->top_bar,2,strlen("Indigo") + 2,ACS_BTEE);

    //write the tabs available
    if (ctx->screen_shown == DEVICE_SCREEN) wattr_on(ctx->top_bar,A_REVERSE,NULL);
    mvwprintw(ctx->top_bar,1,2 + strlen("Indigo"), " Devices[1]");
    if (ctx->screen_shown == DEVICE_SCREEN) wattr_off(ctx->top_bar,A_REVERSE,NULL);

    if (ctx->screen_shown == REQUEST_SCREEN) wattr_on(ctx->top_bar,A_REVERSE,NULL);
    wprintw(ctx->top_bar, " Requests[2]");
    if (ctx->screen_shown == REQUEST_SCREEN) wattr_off(ctx->top_bar,A_REVERSE,NULL);

    if (ctx->screen_shown == TRANSFER_SCREEN) wattr_on(ctx->top_bar,A_REVERSE,NULL);
    wprintw(ctx->top_bar, " Transfers[3]");
    if (ctx->screen_shown == TRANSFER_SCREEN) wattr_off(ctx->top_bar,A_REVERSE,NULL);

    wnoutrefresh(ctx->top_bar);

    //update the bottom bar

    //exiting the app is always shown
    mvwprintw(ctx->bottom_bar,1,1, " Quit [Esc] | Navigate [Up or k|Down or j] |");

    //depending on what is shown, we print different common actions
    switch (ctx->screen_shown) {
        case DEVICE_SCREEN:
            if (maxx < DOCK_DEVINFO_THRESHOLD) {
                wprintw(ctx->bottom_bar," Show Info [Enter] |");
            }
            wprintw(ctx->bottom_bar, " Set trust [t] | Send file [s] | rescan [r]");
            break;
        case REQUEST_SCREEN:
            wprintw(ctx->bottom_bar, "Accept [a] | Decline [d]");
            break;
        case TRANSFER_SCREEN:
            wprintw(ctx->bottom_bar, "Cancel [x] | Pause [p] | Resume [o]");
            break;
        default:
            break;
    }

    wnoutrefresh(ctx->bottom_bar);

    //update the shown pad
    switch (ctx->screen_shown) {
        case DEVICE_SCREEN:
            werase(ctx->devices_pad);
            wmove(ctx->devices_pad,0,0);

            //print all devises in the list
            for (size_t i = 0; i < ctx->device_count; i++) {
                print_device(ctx->devices_pad,ctx->devices + i);

                wmove(ctx->devices_pad,getcury(ctx->devices_pad)+1,0);
            }
            if (maxx < DOCK_DEVINFO_THRESHOLD) {
                const indigo_remote_device_t *const rdev = ctx->devices + ctx->selected_row;

                wmove(ctx->devinfo_pad,0,0);
                //print username
                {
                    char form[32] = {0};
                    sprintf(form, "%%%2ds", MAX_USERNAME_LEN);
                    wattron(ctx->devinfo_pad,A_BOLD);
                    wprintw(ctx->devinfo_pad, form, rdev->username);
                    wattroff(ctx->devinfo_pad,A_BOLD);
                }

                wmove(ctx->devinfo_pad,getcury(ctx->devinfo_pad)+1,0);//move one down

                switch (rdev->status) {
                    case KNOWN_KEY_STATUS_TOO_GOOD:
                        wattron(ctx->devinfo_pad, GREEN | A_BOLD);
                        wprintw(ctx->devinfo_pad, "Super Trust ");
                        wattroff(ctx->devinfo_pad, GREEN | A_BOLD);
                        wprintw(ctx->devinfo_pad, ": Automatically accepts all requests");
                        break;
                    case KNOWN_KEY_STATUS_GOOD:
                        wattron(ctx->devinfo_pad, GREEN);
                        wprintw(ctx->devinfo_pad, "Trust ");
                        wattroff(ctx->devinfo_pad, GREEN);
                        wprintw(ctx->devinfo_pad, ": Receiving files requires manual confirmation");
                        break;
                    case KNOWN_KEY_STATUS_BAD:
                        wattron(ctx->devinfo_pad, RED);
                        wprintw(ctx->devinfo_pad, "Dangerous ");
                        wattroff(ctx->devinfo_pad, RED);
                        wprintw(ctx->devinfo_pad, ": Automatically declines all requests");
                        break;
                    case KNOWN_KEY_STATUS_EVIL_AND_SINISTER:
                        wattron(ctx->devinfo_pad, RED | A_BOLD);
                        wprintw(ctx->devinfo_pad, "Evil and Sinister ");
                        wattroff(ctx->devinfo_pad, RED | A_BOLD);
                        wprintw(ctx->devinfo_pad, ": Automatically declines all requests, but cooler name");
                        break;
                    default:
                        wattron(ctx->devinfo_pad, YELLOW);
                        wprintw(ctx->devinfo_pad, "Unknown ");
                        wattroff(ctx->devinfo_pad, YELLOW);
                        wprintw(ctx->devinfo_pad, ": Trust level not set, requests cannot be accepted before trust is set");
                        break;
                }

                wmove(ctx->devinfo_pad,getcury(ctx->devinfo_pad)+1,0);//move one down

                //print ip
                {
                    uint32_t ip = ntohl(rdev->ip);
                    wattron(ctx->devinfo_pad,A_BOLD);
                    wprintw(ctx->devinfo_pad, "address: ");
                    wattroff(ctx->devinfo_pad,A_BOLD);

                    //wattron(ctx->devinfo_pad, MAGENTA);
                    wprintw(ctx->devinfo_pad, "%u.%u.%u.%u",*((char *)(&ip) + 0),*((char *)(&ip) + 1),*((char *)(&ip) + 2),*((char *)(&ip) + 3));
                    //wattroff(ctx->devinfo_pad, MAGENTA);
                }

                wmove(ctx->devinfo_pad,getcury(ctx->devinfo_pad)+1,0);//move one down

                //print fingerprint (formated id)
                wattron(ctx->devinfo_pad,A_BOLD);
                wprintw(ctx->devinfo_pad, "Fingerprint");
                wattroff(ctx->devinfo_pad, A_BOLD);

                wmove(ctx->devinfo_pad,getcury(ctx->devinfo_pad)+1,0);//move one down

                for (size_t i = 0; i < 4; i++) {
                    for (size_t j = 0; j < 4; j++) {
                        wprintw(ctx->devinfo_pad, "%2x%2x ",(rdev->peer_pk)[i+j], (rdev->peer_pk)[i+j+1]);
                    }
                    wmove(ctx->devinfo_pad,getcury(ctx->devinfo_pad)+1,0);//move one down
                }

                //print the number of waiting requests
                wattron(ctx->devinfo_pad,A_BOLD);
                wprintw(ctx->devinfo_pad, "Requests : ");
                wattroff(ctx->devinfo_pad, A_BOLD);

                {
                    int queued_request_count = 0;

                    for (size_t i = 0; i < ctx->request_count; i++) {
                        if (memcpy((char *)rdev->peer_pk, ctx->requests[i].id,crypto_sign_PUBLICKEYBYTES) == 0)
                            queued_request_count++;
                    }
                    wprintw(ctx->devinfo_pad, "%d requests queued", queued_request_count);
                }

                wmove(ctx->devinfo_pad,getcury(ctx->devinfo_pad)+1,0);//move one down

                //print active client sessions  count
                {
                    int client_session_count = 0;

                    for (size_t i = 0; i < ctx->client_session_count; i++) {
                        if (memcpy((char *)rdev->peer_pk, ctx->client_sessions[i].id,crypto_sign_PUBLICKEYBYTES) == 0)
                            client_session_count++;
                    }

                    wprintw(ctx->devinfo_pad, "sending");

                    wattron(ctx->devinfo_pad,A_BOLD);
                    wprintw(ctx->devinfo_pad, " %d ", client_session_count);
                    wattroff(ctx->devinfo_pad, A_BOLD);

                    wprintw(ctx->devinfo_pad, "files");
                }

                wmove(ctx->devinfo_pad,getcury(ctx->devinfo_pad)+1,0);//move one down

                //print active server session count
                {
                    int server_session_count = 0;

                    for (size_t i = 0; i < ctx->server_session_count; i++) {
                        if (memcpy((char *)rdev->peer_pk, ctx->server_sessions[i].id,crypto_sign_PUBLICKEYBYTES) == 0)
                            server_session_count++;
                    }
                    wprintw(ctx->devinfo_pad, "receiving");

                    wattron(ctx->devinfo_pad,A_BOLD);
                    wprintw(ctx->devinfo_pad, " %d ", server_session_count);
                    wattroff(ctx->devinfo_pad, A_BOLD);

                    wprintw(ctx->devinfo_pad, "files");
                }
            }
            break;
        case REQUEST_SCREEN:
            
            break;
        case TRANSFER_SCREEN:
            break;
        default:
            break;
    }
}

int start_indigo_ui()
{
    ui_context_t *ui_ctx = NULL;
    utf8_char_t ch = 0;
    int ret;
    int maxx, maxy;

    ui_ctx = (ui_context_t *)calloc(1, sizeof(ui_context_t));
    if (ui_ctx == NULL) {
        log_error("[start_indigo_ui] failed to allocate %d bytes for ui context",sizeof(ui_context_t));
        return -1;
    }

    getmaxyx(stdscr,maxy,maxx);

    ui_ctx->main_win = newwin(maxy,maxx,0,0);
    if (ui_ctx->main_win == NULL) {
        free(ui_ctx);
        log_error("[start_indigo_ui] failed to create main window");
        return -1;
    }
    ui_ctx->top_bar= derwin(ui_ctx->main_win,3,maxx,0,0);
    if (ui_ctx->main_win == NULL) {
        log_error("[start_indigo_ui] failed to create top bar sub window");
        goto cleanup;
    }
    ui_ctx->bottom_bar= derwin(ui_ctx->main_win,3,maxx,maxy - 2,0);
    if (ui_ctx->main_win == NULL) {
        free(ui_ctx);
        log_error("[start_indigo_ui] failed to create top bar sub window");
        goto cleanup;
    }

    ui_ctx->devices_pad = newpad(maxy - 6,maxx);
    if (ui_ctx->devices_pad == NULL) {
        log_error("[start_indigo_ui] failed to create new devices window");
        goto cleanup;
    }
    ui_ctx->devinfo_pad = newpad(maxy - 6,maxx/2);
    if (ui_ctx->devinfo_pad == NULL) {
        log_error("[start_indigo_ui] failed to create new devinfo window");
        goto cleanup;
    }

    ui_ctx->requests_pad = newpad(maxy - 6,maxx);
    if (ui_ctx->requests_pad == NULL) {
        log_error("[start_indigo_ui] failed to create new request window");
        goto cleanup;
    }

    ui_ctx->transfers_pad = newpad(maxy - 6,maxx);
    if (ui_ctx->transfers_pad == NULL) {
        log_error("[start_indigo_ui] failed to create new transfer window");
        goto cleanup;
    }


    halfdelay(10);
    noecho();
    keypad(stdscr,TRUE);
    if (has_colors()) {
        start_color();
        init_pair(1, COLOR_GREEN, COLOR_WHITE);
        init_pair(2, COLOR_RED, COLOR_WHITE);
        init_pair(3, COLOR_YELLOW, COLOR_WHITE);
        init_pair(4, COLOR_BLUE, COLOR_WHITE);
        init_pair(5, COLOR_MAGENTA, COLOR_WHITE);
        init_pair(6, COLOR_CYAN, COLOR_WHITE);
    }
    else {
        log_warn("[start_indigo_ui] terminal does not support colors. [developer judges you]");
    }

    while (1) {
        //get the latest data
        ret = get_device_info(&(ui_ctx->devices), &(ui_ctx->device_count));
        if (ret) {
            log_error("[start_indigo_ui] failed to get device info");
            goto cleanup;
        }
        ret = get_client_session_info(&(ui_ctx->client_sessions), &(ui_ctx->client_session_count));
        if (ret) {
            log_error("[start_indigo_ui] failed to get client session info");
            goto cleanup;
        }
        ret = get_server_session_info(&(ui_ctx->server_sessions), &(ui_ctx->server_session_count));
        if (ret) {
            log_error("[start_indigo_ui] failed to get server session info");
            goto cleanup;
        }
        ret = get_file_send_request_info(&(ui_ctx->requests), &(ui_ctx->request_count));
        if (ret) {
            log_error("[start_indigo_ui] failed to get file request info");
            goto cleanup;
        }

        //refresh the ui
        draw_screen(ui_ctx);

        //handle input
        ch = 0;
        ret = get_user_input(stdscr, &ch);
        if (ret == OK) {
            if (ch == '\x1b') {
                // if it is escape we exit
                clear();
                refresh();
                echo();
                return 1;
            }

            if (ch == '\n' || ch == '\r') {

            }

        }
        else if (ret == KEY_CODE_YES) {
            switch (ch) {
                case KEY_BACKSPACE:
                case KEY_DC:
                case KEY_LEFT:
                case KEY_RIGHT:
                case KEY_UP:
                case KEY_DOWN:
                    break;
                case KEY_RESIZE:
                    draw_screen(ui_ctx);
                    break;
                default:
                    break;
            }
        }
    }


    return 0;
    cleanup:
    free_ui_context(ui_ctx);
    echo();
    return 1;
}