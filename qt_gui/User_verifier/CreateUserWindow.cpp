#include "CreateUserWindow.h"

#include "config.h"
#include "crypto_utils.h"
#include "log.h"

CreateUserWindow::CreateUserWindow(QWidget *parent):QWidget(parent)
{
    int ret = 0;
    QSizePolicy policy;


    setWindowTitle("Indigo Verifier");

    m_submitButton = new RoundedButton(indigo_color_to_QColor(INDIGO_COLOR_OFF_WHITE), indigo_color_to_QColor(INDIGO_COLOR_MEDIUM_BLUE)
        ,indigo_color_to_QColor(INDIGO_COLOR_OFF_WHITE), indigo_color_to_QColor(INDIGO_COLOR_DARK_BLUE),
        8,"Log In",this);


    m_errorLabel = new GenericLabel(11,"Arial",indigo_color_to_QColor(INDIGO_COLOR_TERRACOTTA),"Passwords do not match",this);
    m_welcomeLabel = new GenericLabel(20,"Arial",indigo_color_to_QColor(INDIGO_COLOR_OFF_WHITE),"Welcome to Indigo",this);
    m_gridLayout = new QGridLayout(this);
    m_pswEdit1 = new QLineEdit(this);
    m_pswEdit2 = new QLineEdit(this);
    m_usernameEdit = new QLineEdit(this);

    m_welcomeLabel->setAlignment(Qt::AlignCenter);

    m_usernameEdit->setEchoMode(QLineEdit::Normal);
    m_usernameEdit->setPlaceholderText("Enter your username");
    m_usernameEdit->setMinimumHeight(47);
    m_usernameEdit->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);

    m_pswEdit1->setEchoMode(QLineEdit::Password);
    m_pswEdit1->setPlaceholderText(tr("Please enter your password"));
    m_pswEdit1->setMinimumHeight(47);
    m_pswEdit1->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);

    m_pswEdit2->setEchoMode(QLineEdit::Password);
    m_pswEdit2->setPlaceholderText(tr("Please enter your password again"));
    m_pswEdit2->setMinimumHeight(47);
    m_pswEdit2->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);

    m_errorLabel->setAlignment(Qt::AlignLeft | Qt::AlignTop);
    policy = m_errorLabel->sizePolicy();
    policy.setRetainSizeWhenHidden(true);
    m_errorLabel->setSizePolicy(policy);
    m_errorLabel->setFixedSize(500,40);
    m_errorLabel->hide();

    m_welcomeLabel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);

    m_submitButton->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    m_submitButton->setFlat(true);

    connect(m_submitButton, &QPushButton::clicked, this, &CreateUserWindow::onCredentialSubmit);
    connect(m_pswEdit2, &QLineEdit::returnPressed, this, &CreateUserWindow::onCredentialSubmit);
    connect(m_usernameEdit,&QLineEdit::returnPressed,this, &CreateUserWindow::enteredUsername);
    connect(m_pswEdit1,&QLineEdit::returnPressed,this, &CreateUserWindow::enteredPasswordOnce);

    m_gridLayout->addWidget(m_welcomeLabel,0,0,1,1);
    m_gridLayout->addItem(new QSpacerItem(0,15, QSizePolicy::Minimum, QSizePolicy::Fixed),1,0,1,1);
    m_gridLayout->addWidget(m_usernameEdit,2,0,1,1);
    m_gridLayout->addItem(new QSpacerItem(0,50, QSizePolicy::Minimum, QSizePolicy::Fixed), 3, 0, 1, 1);
    m_gridLayout->addWidget(m_pswEdit1,4,0,1,1);
    m_gridLayout->addItem(new QSpacerItem(0,15, QSizePolicy::Minimum, QSizePolicy::Fixed), 5, 0, 1, 1);
    m_gridLayout->addWidget(m_pswEdit2,6,0,1,1);
    m_gridLayout->addWidget(m_errorLabel,7,0,1,1);
    m_gridLayout->addWidget(m_submitButton,9,0,2,1);
    m_gridLayout->addItem(new QSpacerItem(0,163, QSizePolicy::Minimum, QSizePolicy::Fixed),10,0,1,1);

    m_usernameEdit->setFocus();
}

void CreateUserWindow::onCredentialSubmit()
{
    int ret;
    QByteArray psw1_bytes, psw2_bytes, username_bytes;
    size_t len;
    unsigned char psw1[MAX_PSW_LEN];
    unsigned char psw2[MAX_PSW_LEN];
    char username[MAX_USERNAME_LEN * sizeof(uint32_t) + 1];

    if (m_usernameEdit->text().length() == 0) {
        m_errorLabel->setText(tr("Please enter your username"));
        m_errorLabel->show();
        m_usernameEdit->setFocus();
        return;
    }
    if (m_usernameEdit->text().length() > MAX_USERNAME_LEN) {
        m_errorLabel->setText(tr("Username too long, max 32 characters"));
        m_errorLabel->show();
        m_usernameEdit->setFocus();
        return;
    }

    psw1_bytes = m_pswEdit1->text().toUtf8();
    psw2_bytes = m_pswEdit2->text().toUtf8();


    if (psw1_bytes.size()!=psw2_bytes.size()) {
        m_errorLabel->setText(tr("Passwords do not match"));
        m_errorLabel->show();
        m_pswEdit2->clear();
        m_pswEdit2->setFocus();
        emit passwordNotValid();
        return;
    }


    len = psw1_bytes.size();
    if (len > MAX_PSW_LEN) {
        m_errorLabel->setText(tr("Password too long, max 128 bytes"));
        m_errorLabel->show();
        m_pswEdit2->clear();
        m_pswEdit1->setFocus();
        emit passwordNotValid();
        return;
    }

    memset(psw1,0,MAX_PSW_LEN);
    memcpy(psw1,psw1_bytes.constData(),len);

    len = psw2_bytes.size();
    if (len > MAX_PSW_LEN) {
        m_errorLabel->setText(tr("Password too long, max 128 bytes"));
        m_errorLabel->show();
        m_pswEdit2->clear();
        m_pswEdit1->setFocus();
        sodium_memzero(psw1,MAX_PSW_LEN);
        emit passwordNotValid();
        return;
    }

    memset(psw2,0,MAX_PSW_LEN);
    memcpy(psw2,psw2_bytes.constData(),len);


    if (sodium_memcmp(psw1, psw2, MAX_PSW_LEN) != 0) {
        m_errorLabel->setText(tr("Passwords do not match"));
        m_errorLabel->show();
        m_pswEdit2->clear();
        m_pswEdit2->setFocus();
        sodium_memzero(psw1,MAX_PSW_LEN);
        sodium_memzero(psw2,MAX_PSW_LEN);
        emit passwordNotValid();
        return;
    }

    sodium_memzero(psw2,MAX_PSW_LEN);

    ret = save_password_hash(reinterpret_cast<const char *>(psw1), len);
    if (ret != 0) {
        log_error("failed to save password hash");
        emit passwordCreationFailed();
    }
    sodium_memzero(psw1,MAX_PSW_LEN);
    m_pswEdit1->clear();
    m_pswEdit2->clear();

    //here save the password
    username_bytes = m_usernameEdit->text().toUtf8();
    len = psw1_bytes.size();
    if (len > MAX_USERNAME_LEN * sizeof(uint32_t)) len = MAX_USERNAME_LEN * sizeof(uint32_t);
    memcpy(username,username_bytes.constData(),len);
    username[MAX_USERNAME_LEN * sizeof(uint32_t)] = '\0';
    set_username(username);

    emit createdUser();
}

void CreateUserWindow::enteredPasswordOnce()
{
    this->m_pswEdit2->setFocus();
}
void CreateUserWindow::enteredUsername()
{
    this->m_pswEdit1->setFocus();
}