#ifndef INDIGO_USER_VERIFIER_H
#define INDIGO_USER_VERIFIER_H

#include "VerifyWindow.h"
#include "SettingsWindow.h"
#include "CreateUserWindow.h"

#include <QApplication>
#include <QStackedWidget>
#include <QVBoxLayout>

class User_verifier : public QWidget {
    Q_OBJECT
public:
    explicit User_verifier(QWidget *parent);

    int run();
    void* get_master_key();

private slots:
    void onUserCreation();
    void onMasterKeyCreation();

private:
    QLayout *m_layout;
    QStackedWidget* m_stack;

    SettingsWindow* m_settingsWindow;
    CreateUserWindow* m_userWindow;
    VerifyWindow* m_verifyWindow;

    void *master_key;
};

#endif // INDIGO_USER_VERIFIER_H
