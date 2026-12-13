#include "VerifyWindow.h"
#include "VerifyWindow.h"
#include "log.h"

#include "crypto_utils.h"
#include "indigo_errors.h"

VerifyWindow::VerifyWindow(void **masterKey, QWidget *parent) :QWidget(parent)
{
    int ret = 0;
    QSizePolicy policy;

    this->master_key = masterKey;

    setWindowTitle("Indigo Verifier");


    m_loginButton = new RoundedButton(indigo_color_to_QColor(INDIGO_COLOR_OFF_WHITE), indigo_color_to_QColor(INDIGO_COLOR_MEDIUM_BLUE)
        ,indigo_color_to_QColor(INDIGO_COLOR_OFF_WHITE), indigo_color_to_QColor(INDIGO_COLOR_DARK_BLUE),
        8,"Log In",this);


    m_errorLabel = new GenericLabel(11,"Arial",indigo_color_to_QColor(INDIGO_COLOR_TERRACOTTA),"Wrong Password. Please try again",this);

    m_welcomeLabel = new GenericLabel(20,"Arial",indigo_color_to_QColor(INDIGO_COLOR_INDIGO_EXTRA_LIGHT),"Welcome to Indigo", this);
    m_gridLayout = new QGridLayout(this);

    m_pswEdit = new QLineEdit(this);

    this->setLayout(m_gridLayout);

    m_errorLabel->setAlignment(Qt::AlignLeft | Qt::AlignTop);
    policy = m_errorLabel->sizePolicy();
    policy.setRetainSizeWhenHidden(true);
    m_errorLabel->setSizePolicy(policy);
    m_errorLabel->setFixedSize(500,50);
    m_errorLabel->hide();

    m_pswEdit->setEchoMode(QLineEdit::Password);
    m_pswEdit->setPlaceholderText(tr("Please enter your password"));
    m_pswEdit->setMinimumHeight(47);
    m_pswEdit->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);

    m_loginButton->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);

    m_welcomeLabel->setAlignment(Qt::AlignCenter);

    m_loginButton->setFlat(true);

    connect(m_loginButton, &QPushButton::clicked, this, &VerifyWindow::onPasswordSubmit);
    connect(m_pswEdit, &QLineEdit::returnPressed, this, &VerifyWindow::onPasswordSubmit);

    m_gridLayout->addWidget(m_welcomeLabel,0,0,1,1);
    m_gridLayout->addItem(new QSpacerItem(0,15, QSizePolicy::Minimum, QSizePolicy::Fixed),1,0,1,1);

    m_gridLayout->addWidget(m_pswEdit,2,0,1,1);
    m_gridLayout->addWidget(m_errorLabel,3,0,1,1);
    m_gridLayout->addItem(new QSpacerItem(0,60, QSizePolicy::Minimum, QSizePolicy::Fixed),4,0,1,1);

    m_gridLayout->addWidget(m_loginButton,5,0,1,1);
    m_gridLayout->addItem(new QSpacerItem(0,70, QSizePolicy::Minimum, QSizePolicy::Fixed),6,0,1,1);


    m_pswEdit->setFocus();
}

void VerifyWindow::onPasswordSubmit()
{
    int ret;

    ret = validatePassword();
    if (ret == 0) {
        //password is correct and master key is derived
        this->master_key = nullptr;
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

    ret = derive_master_key(q_temp_obj.constData(),q_temp_obj.size(),this->master_key);
    if (ret) {
        log_error("[verify_password] derive_master_key() failed | return %d", ret);
        m_pswEdit->clear();
        return ret;
    }

    m_pswEdit->clear();
    return INDIGO_SUCCESS;
}