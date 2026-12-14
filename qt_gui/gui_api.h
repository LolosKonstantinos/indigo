#ifndef INDIGO_GUI_API_H
#define INDIGO_GUI_API_H

#ifdef __cplusplus
extern "C" {
#endif

int init_gui(int argc, char **argv);
int verify_user(void **master_key);

int start_indigo_ui();

#ifdef __cplusplus
}
#endif

#endif // INDIGO_GUI_API_H
