#include "SettingsWindow.h"

#include "crypto_utils.h"

SettingsWindow::SettingsWindow(QWidget *parent) : QWidget(parent)
{
    this->m_messageLabel = new QLabel(tr("Trying to set up password creation settings...\n"
                                                "Testing for optimal settings for your system.\n"
                                                "This might take several minutes"));
}


int SettingsWindow::run()
{
    int ret = 0;
    this->m_messageLabel->show();
    ret = create_key_derivation_settings();
    this->m_messageLabel->setObjectName("Password creation settings created successfully.");
    this->m_messageLabel->show();
    return ret;
}