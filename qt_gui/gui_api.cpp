#include "gui_api.h"
#include <User_verifier.h>
#include "indigo_errors.h"

#include <QApplication>
#include <QTimer>

static QApplication *app = nullptr;

int init_gui(int argc, char **argv)
{
    app = new QApplication(argc, argv);
    if (app == nullptr) {
        return INDIGO_ERROR_NOT_ENOUGH_MEMORY_ERROR;
    }
    return INDIGO_SUCCESS;
}

int verify_user(void **master_key)
{
    if (master_key == nullptr) return INDIGO_ERROR_INVALID_PARAM;
    if (app == nullptr) return INDIGO_ERROR;

    auto *verifier = new User_verifier(master_key);
    if (verifier == nullptr) return INDIGO_ERROR_NOT_ENOUGH_MEMORY_ERROR;

    verifier->show();

    QTimer::singleShot(0, verifier, &User_verifier::run);

    QApplication::exec();

    delete verifier;

    return INDIGO_SUCCESS;
}

int start_indigo_ui()
{

    return 0;
}