

#include "User_verifier.h"
#include "config.h"
#include "indigo_errors.h"
#include "log.h"
#include "logger.h"

#include <QApplication>
#include <QTimer>
#include <sodium.h>

int main(int argc, char *argv[])
{
    QApplication *app= new QApplication(argc, argv);
    void *master_key = nullptr;

    logger_init();
    FILE *log_file = load_log_file();
    if (log_file == nullptr) {
        return -1;
    }
    log_add_fp(log_file, LOG_TRACE);


    if (sodium_init() == -1) return INDIGO_ERROR_SODIUM_ERROR;

    User_verifier *verifier = new User_verifier(&master_key);

    verifier->show();

    QTimer::singleShot(0, verifier, &User_verifier::run);

    QApplication::exec();

    if (master_key == nullptr) return 1;
    sodium_free(master_key);
    delete app;
    return 0;
}