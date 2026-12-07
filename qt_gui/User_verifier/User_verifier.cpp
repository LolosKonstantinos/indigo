#include "User_verifier.h"
#include <crypto_utils.h>
#include <indigo_types.h>
#include <indigo_errors.h>
#include <logger.h>

User_verifier::User_verifier(QWidget *parent) :QWidget(parent)
{
    this->m_layout = new QVBoxLayout();
    this->m_stack = new QStackedWidget();
    this->m_settingsWindow = new SettingsWindow();
    this->m_userWindow = new CreateUserWindow();
    this->m_verifyWindow = new VerifyWindow();

    this->master_key = nullptr;

    m_stack->addWidget(this->m_settingsWindow);
    m_stack->addWidget(this->m_userWindow);
    m_stack->addWidget(this->m_verifyWindow);

    m_layout->addWidget(this->m_stack);

    connect(this->m_userWindow, &CreateUserWindow::createdUser, this, &User_verifier::onUserCreation);
    connect(this->m_verifyWindow, &VerifyWindow::masterKeyCreated, this, &User_verifier::onMasterKeyCreation);
}


int User_verifier::run()
{
    int ret = 0;

    this->show();
    this->m_stack->show();

    if (!password_hash_exists()) {
        if (!psw_salt_exists()) {
            ret = create_psw_salt(0);
            if (ret != INDIGO_SUCCESS) {
                log_error("[verify_user] create_psw_salt() failed | return %d", ret);
                return ret;
            }
        }
        if (!key_derivation_settings_exist()) {
            this->m_stack->setCurrentWidget(this->m_settingsWindow);
            ret = this->m_settingsWindow->run();
            if (ret != INDIGO_SUCCESS) {
                log_error("[verify_user] create_key_derivation_settings() failed | return %d", ret);
                return ret;
            }
        }

        this->m_stack->setCurrentWidget(this->m_userWindow);
        return 0;
    }
    this->m_stack->setCurrentWidget(this->m_verifyWindow);
    if (signing_key_pair_exists() == 0) {
        ret = create_signing_key_pair(master_key);
        if (ret) {
            log_error("[verify_user] create_signing_key_pair() failed | return %d", ret);
            sodium_free(master_key);
        }
    }
    return ret;
}

void User_verifier::onUserCreation()
{
    this->m_stack->setCurrentWidget(this->m_verifyWindow);

}

void User_verifier::onMasterKeyCreation()
{
    this->master_key = this->m_verifyWindow->get_master_key();
}

void *User_verifier::get_master_key()
{
    return this->master_key;
}