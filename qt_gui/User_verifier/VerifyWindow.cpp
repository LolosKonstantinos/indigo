#include "VerifyWindow.h"
#include "VerifyWindow.h"
#include "log.h"

#include "crypto_utils.h"
#include "indigo_errors.h"

VerifyWindow::VerifyWindow(QWidget *parent) :QWidget(parent)
{
    int ret = 0;

    master_key = nullptr;

    setWindowTitle("Indigo Verifier");

    m_loginButton = new RoundedButton(indigo_color_to_QColor(INDIGO_COLOR_OFF_WHITE), indigo_color_to_QColor(INDIGO_COLOR_INDIGO_LIGHT)
        ,indigo_color_to_QColor(INDIGO_COLOR_DARK_BLUE), indigo_color_to_QColor(INDIGO_COLOR_OFF_WHITE)
        ,6,"Log In");


    m_errorLabel = new QLabel("Wrong Password. Please try again");
    m_welcomeLabel = new QLabel("Welcome to Indigo");
    m_promptLabel = new QLabel("Password");
    m_gridLayout = new QGridLayout();
    m_pswEdit = new QLineEdit();

    m_pswEdit->setEchoMode(QLineEdit::Password);
    m_pswEdit->setPlaceholderText(tr("Please enter your password"));
    m_welcomeLabel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    m_loginButton->setFlat(true);

    connect(m_loginButton, &QPushButton::clicked, this, &VerifyWindow::onPasswordSubmit);
    connect(m_pswEdit, &QLineEdit::returnPressed, this, &VerifyWindow::onPasswordSubmit);

    m_gridLayout->addWidget(m_welcomeLabel,0,0,2,1, Qt::AlignCenter);
    m_gridLayout->addWidget(m_promptLabel,3,0,1,1, Qt::AlignLeft);
    m_gridLayout->addWidget(m_pswEdit,4,0,1,1, Qt::AlignLeft);
    m_gridLayout->addWidget(m_errorLabel,5,0,1,1,Qt::AlignLeft);
    m_gridLayout->addWidget(m_loginButton,6,0,2,1, Qt::AlignRight);

    m_pswEdit->setFocus();
}

void VerifyWindow::onPasswordSubmit()
{
    int ret;

    ret = validatePassword();
    if (ret == 0) {
        //password is correct and master key is derived
        emit masterKeyCreated();
        return;
    }

    if (ret == 1) {
        //the password was incorrect
        //we don't need to take any action
        m_errorLabel->show();
        return;
    }
    //if we did not succeed or didn't get incorrect password that means one thing
    //we got error
    log_error("[onPasswordSubmit] validatePassword failed | return %d", ret);
    emit passwordValidationFailed();
}

int VerifyWindow::validatePassword()
{
    int ret;
    QByteArray q_temp_obj;

    q_temp_obj = m_pswEdit->text().toUtf8();

    ret = cmp_password_hash(q_temp_obj.constData(),q_temp_obj.size());
    if (ret) {
        log_warn("[verify_password] cmp_password_hash() failed | return %d", ret);
        m_pswEdit->clear();
        return ret;
    }

    ret = derive_master_key(q_temp_obj.constData(),q_temp_obj.size(),&master_key);
    if (ret) {
        log_error("[verify_password] derive_master_key() failed | return %d", ret);
        m_pswEdit->clear();
        return ret;
    }

    m_pswEdit->clear();
    return INDIGO_SUCCESS;
}

void *VerifyWindow::get_master_key()
{
    return master_key;
}