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

#include "diplomat.h"

#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EXIST 1
#define INTERNAL 2
#define SYNTAX 3
#define RANGE 4
#define INCOMPATIBLE 5
#define DEPENDENT 6
#define REQUIRED 7
#define INCOMPLETE 8

#define DIPLOMAT_OPTION_SHORT_FLAG  1
#define DIPLOMAT_OPTION_LONG_FLAG   2
#define DIPLOMAT_OPTION_FULL_FLAG   3
#define DIPLOMAT_OPTION_COMMAND     4

typedef struct diplomat_error_t {
    char *arg;
    char *long_name;
    char *long_name2;
    char short_name;
    char short_name2;
    char type;
    char zero[5];
}diplomat_error_t;

static diplomat_in_option_t *saved_options = NULL;
static size_t saved_options_count = 0;
static diplomat_rule_t *saved_rules = NULL;
static size_t saved_rule_count = 0;
static diplomat_out_option_t *saved_out_options = NULL;
static size_t saved_out_options_count = 0;

static diplomat_application_t saved_application = {0};


static char argument_type(char *arg)
{
    size_t len = strlen(arg);
    if (len < 2) {
        return -1;
    }

    if (len == 1 && arg[0] != '-') {
        return DIPLOMAT_OPTION_COMMAND;
    }

    if (arg[0] == '-' && arg[1] == '-') {
        return DIPLOMAT_OPTION_LONG_FLAG;
    }
    if (arg[0] == '-' && arg[1] != '-') {
        return DIPLOMAT_OPTION_SHORT_FLAG;
    }

    return DIPLOMAT_OPTION_COMMAND;
}

static diplomat_in_option_t *find_diplomat_in_option(char *long_name, char short_name)
{
    if (!long_name && short_name == '\0') return NULL;
    for (size_t i = 0; i < saved_options_count; ++i) {
        if (long_name) {
            if (strcmp(saved_options[i].long_name, long_name) == 0) {
                return &saved_options[i];
            }
        }

        if (short_name != '\0') {
            if (saved_options[i].short_name == short_name) {
                return &saved_options[i];
            }
        }
    }
    return NULL;
}

static int is_valid_input_type(char input_type)
{
    switch (input_type) {
        case DIPLOMAT_OPTION_SHORT_FLAG:
        case DIPLOMAT_OPTION_LONG_FLAG:
        case DIPLOMAT_OPTION_COMMAND:
        case DIPLOMAT_OPTION_FULL_FLAG:
            return 1;
        default:
            return 0;
    }
}
static int is_valid_output_type(char output_type)
{
    switch (output_type) {
        case DIPLOMAT_OPTION_TYPE_BOOL:
        case DIPLOMAT_OPTION_TYPE_INT:
        case DIPLOMAT_OPTION_TYPE_FLOAT:
        case DIPLOMAT_OPTION_TYPE_STRING:
            return 1;
        default:
            return 0;
    }
}

static void print_option_help(diplomat_in_option_t *opt)
{
    diplomat_in_option_t *found_opt = NULL;
    char is_incomplete = 0;

    if (!opt) return;
    //print the option description
    if (opt->short_name != '\0')printf("\n-%c\n", opt->short_name);

    if (opt->long_name && (opt->input_type == DIPLOMAT_OPTION_LONG_FLAG
        || opt->input_type == DIPLOMAT_OPTION_FULL_FLAG))
    {
        printf("--%s\n", opt->long_name);
    }

    if (opt->long_name && opt->input_type == DIPLOMAT_OPTION_COMMAND) printf("%s\n", opt->long_name);
    printf("\n%s \n", opt->description);

    //find how it is related with other options

    //print dependencies

    printf("\nParameter is a sub-flag or subcommand of:\n");
    for (size_t i = 0; i < saved_rule_count; ++i) {
        if ((opt->short_name != '\0' && saved_rules[i].short_name1 == opt->short_name)
                    || (opt->long_name &&  saved_rules[i].long_name1
                        && strcmp(opt->long_name, saved_rules[i].long_name1) == 0))
        {
            if (saved_rules[i].rule_type == DIPLOMAT_RULE_DEPENDENT) {
                char printed = 0;

                found_opt = find_diplomat_in_option(saved_rules[i].long_name2, saved_rules[i].short_name2);
                if (!found_opt) continue;

                if (saved_rules[i].short_name2 != '\0') {
                    printed = 1;
                    printf("[ -%c", saved_rules[i].short_name2);
                }
                if (saved_rules[i].long_name2) {
                    if (printed) printf(" , ");
                    else printf("[ ");

                    if (found_opt->input_type == DIPLOMAT_OPTION_LONG_FLAG
                        || found_opt->input_type == DIPLOMAT_OPTION_FULL_FLAG) printf("--");
                    printf("%s ]", saved_rules[i].long_name2);
                    printed = 2;
                }
                if (printed == 1) printf(" ]");

                if (printed > 0)printf("%s", found_opt->description);
            }
        }
    }

    printf("\nSUBCOMMANDS and SUB-FLAGS:\n");
    for (size_t i = 0; i < saved_rule_count; ++i) {
        if (saved_rules[i].rule_type == DIPLOMAT_RULE_DEPENDENT) {
                if ((opt->short_name != '\0' && saved_rules[i].short_name2 == opt->short_name)
                    || (opt->long_name &&  saved_rules[i].long_name2
                        && strcmp(opt->long_name, saved_rules[i].long_name2) == 0))
                {

                char printed = 0;

                found_opt = find_diplomat_in_option(saved_rules[i].long_name1, saved_rules[i].short_name1);
                if (!found_opt) continue;

                if (saved_rules[i].short_name1 != '\0') {
                    printed = 1;
                    printf("[ -%c", saved_rules[i].short_name1);
                }
                if (saved_rules[i].long_name1) {
                    if (printed) printf(" , ");
                    else printf("[ ");

                    if (found_opt->input_type == DIPLOMAT_OPTION_LONG_FLAG
                        || found_opt->input_type == DIPLOMAT_OPTION_FULL_FLAG) printf("--");
                    printf("%s ]", saved_rules[i].long_name1);
                    printed = 2;
                }
                if (printed == 1) printf(" ]");

                if (printed > 0)printf("%s", found_opt->description);
            }
        }
    }

    printf("\nINCOMPATIBLE WITH:\n");
    for (size_t i = 0; i < saved_rule_count; ++i) {
        if (saved_rules[i].rule_type == DIPLOMAT_RULE_INCOMPATIBLE) {
            if ((opt->short_name != '\0' && saved_rules[i].short_name1 == opt->short_name)
                        || (opt->long_name &&  saved_rules[i].long_name1
                            && strcmp(opt->long_name, saved_rules[i].long_name1) == 0))
            {
                char printed = 0;

                found_opt = find_diplomat_in_option(saved_rules[i].long_name2, saved_rules[i].short_name2);
                if (!found_opt) continue;

                if (saved_rules[i].short_name2 != '\0') {
                    printed = 1;
                    printf("[ -%c", saved_rules[i].short_name2);
                }
                if (saved_rules[i].long_name2) {
                    if (printed) printf(" , ");
                    else printf("[ ");

                    if (found_opt->input_type == DIPLOMAT_OPTION_LONG_FLAG
                        || found_opt->input_type == DIPLOMAT_OPTION_FULL_FLAG) printf("--");
                    printf("%s ]", saved_rules[i].long_name2);
                    printed = 2;
                }
                if (printed == 1) printf(" ]");

                if (printed > 0)printf("%s", found_opt->description);
            }
        }
    }
}

static int help(int argc, char *const argv[])
{
    char *help_short = NULL;
    char type;
    diplomat_in_option_t *option = NULL;

    for (int i = 0; i < argc; ++i) {
        type = argument_type(argv[i]);
        if (type == DIPLOMAT_OPTION_SHORT_FLAG) {
            help_short = strchr(argv[i], DIPLOMAT_HELP_SHORT);
            if (help_short != NULL) {

                if (help_short == argv[i] + 1) {
                    if (i > 1) {
                        type = argument_type(argv[i - 1]);
                        if (type == DIPLOMAT_OPTION_SHORT_FLAG) {
                            option = find_diplomat_in_option(NULL,argv[i-1][strlen(argv[i-1]) -1]);
                        }
                        else if (type == DIPLOMAT_OPTION_LONG_FLAG) {
                            option = find_diplomat_in_option(argv[i] + 2,'\0');
                        }
                        else if (type == DIPLOMAT_OPTION_COMMAND) {
                            option = find_diplomat_in_option(argv[i],'\0');
                        }
                        if (option) print_option_help(option);
                        return 1;
                    }
                    return 1;
                }

                if (saved_application.help_text) printf("%s \n", saved_application.help_text);

                option = find_diplomat_in_option(NULL, *(help_short - 1));
                if (option) print_option_help(option);
                return 1;
            }
        }
        else if (type == DIPLOMAT_OPTION_LONG_FLAG || type == DIPLOMAT_OPTION_COMMAND) {
            if (strcmp(argv[i], DIPLOMAT_HELP_LONG) == 0 || strcmp(argv[i], DIPLOMAT_HELP_COMMAND) == 0) {
                if (i > 1) {
                    type = argument_type(argv[i - 1]);
                    if (type == DIPLOMAT_OPTION_SHORT_FLAG) {
                        option = find_diplomat_in_option(NULL,argv[i-1][strlen(argv[i-1]) -1]);
                    }
                    else if (type == DIPLOMAT_OPTION_LONG_FLAG) {
                        option = find_diplomat_in_option(argv[i] + 2,'\0');
                    }
                    else if (type == DIPLOMAT_OPTION_COMMAND) {
                        option = find_diplomat_in_option(argv[i],'\0');
                    }

                    if (option) print_option_help(option);
                    return 1;
                }

                if (saved_application.help_text) printf("%s \n", saved_application.help_text);
                return 1;
            }
        }
        else {
            if (saved_application.help_text) printf("%s \n", saved_application.help_text);
            return -1;
        }
    }

    return 0;
}

int diplomat_add_option(const char *option_text, const char *long_name, const char short_name,
                               const char input_type, const char output_type, const diplomat_callback_fn callback)
{
    diplomat_in_option_t *opt;
    diplomat_in_option_t option = {0};
    void * tmp = NULL;

    //description is mandatory. we create help text automatically.
    //So if this text is missing the help is not helpful
    if (!option_text) return 1;
    option.description = strdup(option_text);
    if (!option.description) {
        return -1;
    }
    option.callback = callback ? callback : NULL;

    option.long_name = long_name ? strdup(long_name) : NULL;
    if (long_name && !option.long_name) {
        free(option.description);
        return -1;
    }
    option.short_name = short_name;
    //check if the option is already added
    opt = find_diplomat_in_option(option.long_name, option.short_name);
    if (opt) return 1;

    if (is_valid_input_type(input_type) == 0 || is_valid_output_type(output_type) == 0) return 1;
    option.input_type = input_type;
    option.output_type = output_type;

    //check if the option is valid
    if (!option.long_name && option.short_name == '\0') return 1;
    if (option.input_type == DIPLOMAT_OPTION_SHORT_FLAG && (option.short_name == '\0' || option.long_name)) return 1;
    if (option.input_type == DIPLOMAT_OPTION_LONG_FLAG && (option.short_name != '\0' || !option.long_name)) return 1;
    if (option.input_type == DIPLOMAT_OPTION_FULL_FLAG && (option.short_name == '\0' || !option.long_name)) return 1;
    if (option.input_type == DIPLOMAT_OPTION_COMMAND   && (option.short_name != '\0' || !option.long_name)) return 1;

    //we cannot accept empty string
    if (option.long_name && strlen(option.long_name) < 1) return 1;

    tmp = realloc(saved_options, saved_options_count + 1);
    if (!tmp) {
        return -1;
    }
    saved_options = tmp;
    saved_options[saved_options_count] = option;
    ++saved_options_count;

    return 0;
}
static int is_valid_rule_type(char type)
{
    switch (type) {
        case DIPLOMAT_RULE_DEPENDENT:
        case DIPLOMAT_RULE_INCOMPATIBLE:
        case DIPLOMAT_RULE_INCOMPLETE:
        case DIPLOMAT_RULE_REQUIRED:
            return 1;
        default:
            return 0;
    }
}

int diplomat_add_rule(const char rule_type, char *opt1_lname, const char opt1_sname, char *opt2_lname,
                             const char opt2_sname)
{
    diplomat_rule_t rule = {0};
    void * tmp = NULL;
    if (!opt1_lname && opt1_sname == '\0') return 1;

    if (is_valid_rule_type(rule_type) == 0) return 1;
    rule.rule_type = rule_type;

    rule.long_name1 = opt1_lname ? strdup(opt1_lname) : NULL;
    rule.short_name1 = opt1_sname;

    if (rule_type == DIPLOMAT_RULE_REQUIRED || rule_type == DIPLOMAT_RULE_INCOMPLETE) {
        rule.long_name2 = NULL;
        rule.short_name2 = '\0';
    }
    else {
        if (!opt2_lname && opt2_sname == '\0') return 1;
        rule.long_name2 = opt2_lname ? strdup(opt2_lname) : NULL;
        rule.short_name2 = opt2_sname;
    }

    //check if the rule already exists
    for (size_t i = 0; i < saved_rule_count; ++i) {
        if (rule.long_name1 && saved_rules[i].long_name1) {
            if (strcmp(rule.long_name1, saved_rules[i].long_name1) == 0
                && saved_rules[i].rule_type == rule.rule_type)
            {
                if (rule.long_name2
                    && saved_rules[i].long_name2
                    && strcmp(rule.long_name2, saved_rules[i].long_name2) == 0) return 1;
            }
        }

        if (rule.short_name1 != '\0' && saved_rules[i].short_name1 != '\0') {
            if (rule.short_name1 == saved_rules[i].short_name1
                && saved_rules[i].rule_type == rule.rule_type)
            {
                if (rule.short_name2 != '\0' && saved_rules[i].short_name2 != '\0'
                    && rule.short_name2 == saved_rules[i].short_name2 ) return 1;
            }
        }
    }

    tmp = realloc(saved_rules, saved_rule_count + 1);
    if (!tmp) {
        return -1;
    }
    saved_rules = tmp;
    saved_rules[saved_rule_count] = rule;
    ++saved_rule_count;

    return 0;
}

static void init_diplomat_out_option(diplomat_out_option_t *out_option,diplomat_in_option_t *in_option, diplomat_flag_data_u flag_data)
{
    if (in_option->long_name)out_option->long_name = strdup(in_option->long_name);
    else {
        out_option->long_name = NULL;
    }
    out_option->short_name = in_option->short_name;
    out_option->input_type = in_option->input_type;
    out_option->output_type = in_option->output_type;

    out_option->data = flag_data;
}

static void free_diplomat_out_option(diplomat_out_option_t *option)
{
    free(option->long_name);
}


static int is_valid_non_bool_argument(char *arg)
{
    char *equal_char_position;
    char type;
    size_t len = strlen(arg);

    type = argument_type(arg);
    if (type == -1) {
        return 0;
    }

    if (len < 4 && type == DIPLOMAT_OPTION_SHORT_FLAG) {
        equal_char_position = strchr(arg, '=');
        //there needs to be an equal sign in the option
        if (!equal_char_position) return 0;
        //check if there is a value after the equal sign
        if (equal_char_position == arg + len - 1) return 0;
        //check if the equal sign is not after the first flag
        //we don't allow multiple flags when at least one is not boolean
        if (equal_char_position != arg + 2) return 0;
    }

    if (len < 5 && type == DIPLOMAT_OPTION_LONG_FLAG) {
        equal_char_position = strchr(arg, '=');
        if (!equal_char_position) return 0;
        if (equal_char_position == arg + len - 1) return 0;
        if (equal_char_position == arg + 3) return 0;
    }

    //command arguments are always boolean
    if (type == DIPLOMAT_OPTION_COMMAND) return 0;

    return 1;
}

static int str_is_int(char *str)
{
    if (!str) return 0;
    if (*str == '-') str++;

    while (*str) {
        if (!isdigit(*str)) return 0;
        ++str;
    }
    return 1;
}
static int str_is_float(const char *str)
{
    char *ret;
    size_t len = strlen(str);
    if (len < 2) return 0;
    ret = strchr(str, '.');
    if (!ret) return 0;
    if (ret == str + len - 1) return 0;
    while (*str) {
        if (str != ret && !isdigit(*str)) return 0;
        ++str;
    }
    return 1;
}


int diplomat_argue(const int argc,char * const argv[], diplomat_out_option_t **options, size_t *count)
{
    int ret;
    char type;
    diplomat_flag_data_u data;
    diplomat_in_option_t *input_option;
    diplomat_out_option_t *output_options = NULL;
    size_t output_option_count = 0;
    size_t arg_len = 0;
    void *tmp = NULL;
    diplomat_error_t err = {0};

    if (saved_application.always_prepend_text) printf("%s\n", saved_application.always_prepend_text);

    //if the user asks for help, print help and exit.
    if (help(argc,argv)) exit(0);

    //extract flags from argument vector
    for (int i = 1; i < argc; ++i) {
        arg_len = strlen(argv[i]);
        type = argument_type(argv[i]);
        if (type == -1) continue;

        if (type == DIPLOMAT_OPTION_SHORT_FLAG) {
            for (size_t j = 1; j < arg_len; ++j) {
                input_option = find_diplomat_in_option(NULL, argv[i][j]);
                if (!input_option) {
                    err.type = EXIST;
                    err.arg = argv[i];
                    err.long_name = NULL;
                    err.short_name = argv[i][j];
                    goto cleanup;
                }

                tmp = realloc(output_options, output_option_count + 1);
                if (!tmp) {
                    err.type = INTERNAL;
                    err.arg = argv[i];
                    err.long_name = NULL;
                    err.short_name = '\0';
                    goto cleanup;
                }
                output_options = tmp;
                output_option_count += 1;

                if (input_option->output_type != DIPLOMAT_OPTION_TYPE_BOOL) {
                    char *data_ptr;
                    ret = is_valid_non_bool_argument(argv[i]);
                    if (!ret) {
                        err.type = SYNTAX;
                        err.arg = argv[i];
                        err.long_name = NULL;
                        err.short_name = argv[i][j];
                        goto cleanup;
                    }

                    data_ptr = strchr(argv[i], '=');
                    data_ptr += 1;

                    switch (input_option->output_type) {
                        case DIPLOMAT_OPTION_TYPE_FLOAT:
                            if (str_is_float(data_ptr)) {
                                data.data_float = strtod(data_ptr, NULL);
                                if (errno == ERANGE) {
                                    err.type = RANGE;
                                    err.arg = argv[i];
                                    err.long_name = NULL;
                                    err.short_name = argv[i][j];
                                    goto cleanup;
                                }
                            }
                            else {
                                err.type = INTERNAL;
                                err.arg = argv[i];
                                err.long_name = NULL;
                                err.short_name = '\0';
                                goto cleanup;
                            }
                            break;
                        case DIPLOMAT_OPTION_TYPE_INT:
                            if (str_is_int(data_ptr)) {
                                data.data_int = strtoll(data_ptr, NULL, 0);
                                if (errno == ERANGE) {
                                    err.type = RANGE;
                                    err.arg = argv[i];
                                    err.long_name = NULL;
                                    err.short_name = argv[i][j];
                                    goto cleanup;
                                }
                            }
                            else {
                                err.type = INTERNAL;
                                err.arg = argv[i];
                                err.long_name = NULL;
                                err.short_name = '\0';
                                goto cleanup;
                            }
                            break;
                        case DIPLOMAT_OPTION_TYPE_STRING:
                            data.data_string = strdup(data_ptr);
                            if (data.data_string == NULL) {
                                err.type = INTERNAL;
                                err.arg = argv[i];
                                err.long_name = NULL;
                                err.short_name = '\0';
                                goto cleanup;
                            }
                            break;
                        default:
                            break;
                    }
                    init_diplomat_out_option(&output_options[output_option_count], input_option, data);

                    break;
                }

                data.data_bool = 1;
                init_diplomat_out_option(&output_options[output_option_count], input_option, data);
            }
        }
        else if (type == DIPLOMAT_OPTION_LONG_FLAG) {
            input_option = find_diplomat_in_option(argv[i]+2,'\0' );
            if (!input_option) {
                err.type = EXIST;
                err.arg = argv[i];
                err.long_name = argv[i] + 2;
                err.short_name = '\0';
                goto cleanup;
            }

            tmp = realloc(output_options, output_option_count + 1);
            if (!tmp) {
                err.type = INTERNAL;
                err.arg = argv[i];
                err.long_name = NULL;
                err.short_name = '\0';
                goto cleanup;
            }
            output_options = tmp;
            output_option_count += 1;

            if (input_option->output_type != DIPLOMAT_OPTION_TYPE_BOOL) {
                char *data_ptr;
                ret = is_valid_non_bool_argument(argv[i]);
                if (!ret) {
                    err.type = SYNTAX;
                    err.arg = argv[i];
                    err.long_name =  argv[i] + 2;
                    err.short_name = '\0';
                    goto cleanup;
                }

                data_ptr = strchr(argv[i], '=');
                data_ptr += 1;

                switch (input_option->output_type) {
                    case DIPLOMAT_OPTION_TYPE_FLOAT:
                        if (str_is_float(data_ptr)) {
                            data.data_float = strtod(data_ptr, NULL);
                            if (errno == ERANGE) {
                                err.type = RANGE;
                                err.arg = argv[i];
                                err.long_name =  argv[i] + 2;
                                err.short_name = '\0';
                                goto cleanup;
                            }
                        }
                        else {
                            err.type = INTERNAL;
                            err.arg = argv[i];
                            err.long_name =  NULL;
                            err.short_name = '\0';
                            goto cleanup;
                        }
                        break;
                    case DIPLOMAT_OPTION_TYPE_INT:
                        if (str_is_int(data_ptr)) {
                            data.data_int = strtoll(data_ptr, NULL, 0);
                            if (errno == ERANGE) {
                                err.type = RANGE;
                                err.arg = argv[i];
                                err.long_name =  argv[i] + 2;
                                err.short_name = '\0';
                                goto cleanup;
                            }
                        }
                        else {
                            err.type = INTERNAL;
                            err.arg = argv[i];
                            err.long_name =  NULL;
                            err.short_name = '\0';
                            goto cleanup;
                        }
                        break;
                    case DIPLOMAT_OPTION_TYPE_STRING:
                        data.data_string = strdup(data_ptr);
                        break;
                    default:
                        break;
                }
                init_diplomat_out_option(&output_options[output_option_count], input_option, data);
            }
            else{
                data.data_bool = 1;
                init_diplomat_out_option(&output_options[output_option_count], input_option, data);
            }
        }
        else {
            input_option = find_diplomat_in_option(argv[i],'\0' );
            if (!input_option) {
                err.type = EXIST;
                err.arg = argv[i];
                err.long_name =  argv[i];
                err.short_name = '\0';
                goto cleanup;
            }

            tmp = realloc(output_options, output_option_count + 1);
            if (!tmp) {
                err.type = INTERNAL;
                err.arg = argv[i];
                err.long_name =  NULL;
                err.short_name = '\0';
                goto cleanup;
            }
            output_options = tmp;
            output_option_count += 1;

            data.data_bool = 1;
            init_diplomat_out_option(&output_options[output_option_count], input_option, data);
        }
    }

    //check if the rules are applied
    err.arg = NULL;
    for (uint64_t i = 0; i < output_option_count; ++i) {
        //check if the current option follows all rules
        for (size_t r = 1; r < saved_rule_count; ++r) {
            //check the current out option for all rules

            //check if the current rule applies to this option
            if (output_options[i].long_name &&  saved_rules[r].long_name1) {
                err.long_name =  output_options[i].long_name;
                err.short_name = '\0';
                if (strcmp(output_options[i].long_name, saved_rules[r].long_name1) != 0) continue;
            }
            else if (output_options[i].short_name != '\0' && saved_rules[r].short_name1 != '\0') {
                err.long_name = NULL;
                err.short_name = saved_rules[r].short_name1;
                if (output_options[i].short_name != saved_rules[r].short_name1) continue;
            }
            else {
                err.type = INTERNAL;
                err.long_name =  NULL;
                err.short_name = '\0';
                goto cleanup;
            }

            switch (saved_rules[r].rule_type) {
                case DIPLOMAT_RULE_INCOMPATIBLE:
                    err.type = INCOMPATIBLE;
                    //check if the incompatible flag is in the list
                    for (size_t k = 1; k < output_option_count; ++k) {
                        if (saved_rules[r].long_name2) {
                            if (strcmp(output_options[k].long_name, saved_rules[r].long_name2) == 0) {
                                err.long_name2 = saved_rules[r].long_name2;
                                err.short_name2 = '\0';
                                goto cleanup;
                            }
                        }

                        if (saved_rules[r].short_name2 != '\0') {
                            if (output_options[k].short_name == saved_rules[r].short_name2) {
                                err.long_name2 = NULL;
                                err.short_name2 = saved_rules[r].short_name2;
                                goto cleanup;
                            }
                        }
                    }
                    break;
                case DIPLOMAT_RULE_DEPENDENT: {
                    char found_dependency = 0;
                    err.type = DEPENDENT;

                    //check if the dependence rule flag is in the list
                    for (size_t k = 1; k < output_option_count; ++k) {
                        if (saved_rules[r].long_name2) {
                            if (strcmp(output_options[k].long_name, saved_rules[r].long_name2) == 0) {
                                err.long_name2 = saved_rules[r].long_name2;
                                err.short_name2 = '\0';
                                found_dependency = 1;
                            }
                        }

                        if (saved_rules[r].short_name2 != '\0') {
                            if (output_options[k].short_name == saved_rules[r].short_name2) {
                                err.long_name2 = NULL;
                                err.short_name2 = saved_rules[r].short_name2;
                                found_dependency = 1;
                            }
                        }
                    }

                    if (!found_dependency) goto cleanup;

                    break;
                }
                case DIPLOMAT_RULE_INCOMPLETE:{
                    char found_dependency = 0;
                    err.type = INCOMPLETE;

                    //we need to find an argument with dependency to this option

                    for (size_t k = 0; k < output_option_count; ++k) {
                        for (size_t l = 0; l < saved_rule_count; ++l) {
                            if (output_options[i].long_name
                                &&output_options[k].long_name
                                && saved_rules[l].long_name1)
                            {
                                if (strcmp(output_options[k].long_name, saved_rules[l].long_name1) == 0
                                    && strcmp(output_options[i].long_name, saved_rules[l].long_name2) == 0)
                                {
                                    err.long_name2 = saved_rules[l].long_name2;
                                    err.short_name2 = '\0';
                                    found_dependency = 1;
                                }
                            }
                            else if (output_options[i].short_name != '\0'
                                && output_options[k].short_name != '\0'
                                && saved_rules[l].short_name1 != '\0')
                            {
                                if (output_options[k].short_name == saved_rules[l].short_name1
                                    && output_options[i].short_name == saved_rules[l].short_name2)
                                {
                                    err.long_name2 = NULL;
                                    err.short_name2 = saved_rules[l].short_name2;
                                    found_dependency = 1;
                                }
                            }
                            else {
                                err.type = INTERNAL;
                                err.long_name =  NULL;
                                err.short_name = '\0';
                                goto cleanup;
                            }
                        }

                    }

                    if (!found_dependency) goto cleanup;

                    break;
                }
                default:
                    break;
            }
        }
    }

    //check if all required arguments are included
    {
        char found_dependency = 0;
        err.type = REQUIRED;

        for (uint64_t i = 0; i < saved_rule_count; ++i) {
            if (saved_rules[i].rule_type != DIPLOMAT_RULE_REQUIRED) continue;

            for (size_t k = 1; k < output_option_count; ++k) {
                if (output_options[k].long_name && saved_rules[i].long_name2) {
                    if (strcmp(output_options[k].long_name, saved_rules[i].long_name2) == 0) {
                        err.long_name2 = saved_rules[i].long_name2;
                        err.short_name2 = '\0';
                        found_dependency = 1;
                    }
                }

                if (output_options[k].short_name != '\0' && saved_rules[i].short_name2 != '\0') {
                    if (output_options[k].short_name == saved_rules[i].short_name2) {
                        err.long_name2 = NULL;
                        err.short_name2 = saved_rules[i].short_name2;
                        found_dependency = 1;
                    }
                }
            }
        }

        if (found_dependency == 0) goto cleanup;
    }

    //call any callbacks
    for (size_t k = 1; k < output_option_count; ++k) {
        input_option = find_diplomat_in_option(output_options[k].long_name, output_options[k].short_name);
        if (input_option == NULL) {
            err.type = INTERNAL;
            err.long_name =  NULL;
            err.short_name = '\0';
            goto cleanup;
        }

        if (input_option->callback) input_option->callback();
    }

    saved_out_options = output_options;
    saved_out_options_count = output_option_count;

    *options = output_options;
    *count = output_option_count;

    if (saved_application.always_append_text) printf("%s\n", saved_application.always_append_text);
    return 0;

    cleanup:
    if (saved_application.error_prepend_text) printf("%s\n", saved_application.error_prepend_text);
    //print the error that needs to be printed;
    switch (err.type) {
        case EXIST: {
            if (err.short_name != '\0')
                fprintf(stderr, "In parameter %s: %c is not a valid flag\n", err.arg, err.short_name);
            else
                fprintf(stderr, "Parameter %s is not a valid flag\n", err.long_name);

            break;
        }
        case INTERNAL:
            fprintf(stderr,"An internal error occurred\n");
            break;
        case SYNTAX:
            fprintf(stderr,"Syntax error at parameter %s. \n", err.arg);
            break;
        case RANGE:
            fprintf(stderr, "Numerical value out of range provided for parameter %s\n", err.arg);
            break;
        case INCOMPATIBLE:
            fprintf(stderr,"Parameters ");

            if (err.short_name != '\0') {
                fprintf(stderr,"%c ",err.short_name );
            }
            else {
                fprintf(stderr,"%s ",err.long_name );
            }

            if (err.short_name2 != '\0') {
                fprintf(stderr,"and %c ",err.short_name2 );
            }
            else {
                fprintf(stderr,"and %s ",err.long_name2);
            }

            fprintf(stderr, "are incompatible and can NOT be used together\n");
            break;

        case DEPENDENT:
            fprintf(stderr,"Parameter ");

            if (err.short_name != '\0') {
                fprintf(stderr,"%c depends on",err.short_name );
            }
            else {
                fprintf(stderr,"%s depends on",err.long_name );
            }

            if (err.short_name2 != '\0') {
                fprintf(stderr,"%c ",err.short_name2 );
            }
            else {
                fprintf(stderr,"%s ",err.long_name2);
            }

            fprintf(stderr, "and it was not found\n");
            break;
        case REQUIRED:
            fprintf(stderr,"Mandatory parameter ");
            if (err.short_name != '\0') {
                fprintf(stderr,"%c ",err.short_name );
            }
            else {
                fprintf(stderr,"%s ",err.long_name );
            }
            fprintf(stderr, "was not found.\n");
        case INCOMPLETE:
            fprintf(stderr,"Parameter ");
            if (err.short_name != '\0') {
                fprintf(stderr,"%c ",err.short_name );
            }
            else {
                fprintf(stderr,"%s ",err.long_name );
            }
            fprintf(stderr, "is incomplete.\nThis parameter cannot be used alone, you need to specify a subcommand");
            break;
        default:
            break;
    }

    //free everything
    for (size_t i = 0; i < output_option_count; ++i) {
        free_diplomat_out_option(&output_options[i]);
    }
    free(output_options);
    *options = NULL;
    *count = 0;

    if (saved_application.error_append_text) printf("%s\n", saved_application.error_append_text);
    if (saved_application.always_append_text) printf("%s\n", saved_application.always_append_text);
    return -1;
}
void free_diplomat(void)
{
    for (size_t i = 0; i < saved_out_options_count; ++i) {
        free_diplomat_out_option(&saved_out_options[i]);
    }
    free(saved_out_options);

    for (size_t i = 0; i < saved_rule_count; ++i) {
        if (saved_rules[i].long_name1)free(saved_rules[i].long_name1);
        if (saved_rules[i].long_name2)free(saved_rules[i].long_name2);
    }
    free(saved_rules);

    for (size_t i = 0; i < saved_options_count; ++i) {
        if (saved_options[i].long_name)free(saved_options[i].long_name);
        if (saved_options[i].description)free(saved_options[i].description);
    }
    free(saved_options);

    free(saved_application.always_append_text);
    free(saved_application.always_prepend_text);
    free(saved_application.error_append_text);
    free(saved_application.error_prepend_text);
}

int diplomat_add_application_context(diplomat_application_t *app)
{
    if (!app) return -1;
    saved_application.always_append_text = app->always_append_text ? strdup(app->always_append_text) : NULL;
    saved_application.always_prepend_text = app->always_prepend_text ? strdup(app->always_prepend_text) : NULL;
    saved_application.error_append_text = app->error_append_text ? strdup(app->error_append_text) : NULL;
    saved_application.error_prepend_text = app->error_prepend_text ? strdup(app->error_prepend_text) : NULL;
    saved_application.help_text = app->help_text ? strdup(app->help_text) : NULL;

    if ((app->always_append_text && !saved_application.always_append_text)
        || (app->always_prepend_text && !saved_application.always_prepend_text)
        || (app->error_append_text && !saved_application.error_append_text)
        || (app->error_prepend_text && !saved_application.error_prepend_text)
        || (app->help_text && !saved_application.help_text))
    {
        free(saved_application.always_append_text);
        saved_application.always_append_text = NULL;

        free(saved_application.always_prepend_text);
        saved_application.always_prepend_text = NULL;

        free(saved_application.error_append_text);
        saved_application.error_append_text = NULL;

        free(saved_application.error_prepend_text);
        saved_application.error_prepend_text = NULL;

        free(saved_application.help_text);
        saved_application.help_text = NULL;
    }
    return 0;
}
