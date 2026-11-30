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

#ifndef INDIGO_DIPLOMAT_H
#define INDIGO_DIPLOMAT_H

#define DIPLOMAT_OPTION_TYPE_BOOL   1
#define DIPLOMAT_OPTION_TYPE_INT    2
#define DIPLOMAT_OPTION_TYPE_FLOAT  3
#define DIPLOMAT_OPTION_TYPE_STRING 4

#define DIPLOMAT_RULE_DEPENDENT    1
#define DIPLOMAT_RULE_INCOMPLETE   2
#define DIPLOMAT_RULE_INCOMPATIBLE 3
#define DIPLOMAT_RULE_REQUIRED     4

#define DIPLOMAT_HELP_SHORT 'h'
#define DIPLOMAT_HELP_LONG "--help"
#define DIPLOMAT_HELP_COMMAND "help"

#include <stddef.h>

typedef void(*diplomat_callback_fn)(void);

typedef struct diplomat_application_t {
    char *always_prepend_text;
    char *error_prepend_text;
    char *help_text;
    char *always_append_text;
    char *error_append_text;
}diplomat_application_t ;

typedef struct diplomat_in_option_t {
    diplomat_callback_fn callback;
    char *description;
    char *command;
    char *long_name;
    char short_name;
    char output_type;
    unsigned char zero[6];
}diplomat_in_option_t;

#define DIPLOMAT_NULL_IN_OPTION ((diplomat_in_option_t){.callback=NULL,.description=NULL,.command = NULL,.long_name=NULL,.short_name=0,.output_type=0,.zero={0}})

typedef struct diplomat_option_group_t {
    diplomat_in_option_t *options;
    char *title;
    char *description;
}diplomat_option_group_t;

typedef struct diplomat_rule_t {
    char *long_name1;
    char *long_name2;
    char *command1;
    char *command2;
    char short_name1;
    char short_name2;
    char rule_type;
    char zero[5];
}diplomat_rule_t;

#define DIPLOMAT_NULL_RULE ((diplomat_rule_t){.long_name1 = NULL,.long_name2 = NULL,.short_name1 = 0,.short_name2 = 0,.rule_type = 0,.zero = {0}})

typedef union {
    double data_float;
    char *data_string;
    char data_bool;
    long long data_int;
}diplomat_flag_data_u;

typedef struct diplomat_out_option_t {
    char *long_name;
    char *command;
    diplomat_flag_data_u data;
    char short_name;
    char output_type;
    unsigned char zero[6];
}diplomat_out_option_t;

#define DIPLOMAT_NULL_OUT_OPTION ((diplomat_out_option_t){.long_name = NULL,.command = NULL,.data = {0},.short_name = 0,.output_type = 0,.zero = {0}})


int diplomat_add_option(const char *option_text, const char *long_name, char short_name, char input_type,
                                        char output_type,diplomat_callback_fn callback);
int diplomat_add_group(const diplomat_option_group_t *group);
int diplomat_add_rule(char rule_type, char *opt1_lname, char opt1_sname, char *opt2_lname, char opt2_sname);

int diplomat_add_application_context(diplomat_application_t *app);

int diplomat_argue(int argc,char *const argv[], diplomat_out_option_t **options, size_t *count);

void free_diplomat(void);

#endif // INDIGO_DIPLOMAT_H
