#include "SettingsWindow.h"

#include "crypto_utils.h"

#include <QThread>

SettingsWindow::SettingsWindow(QWidget *parent) : QWidget(parent)
{
    this->m_messageLabel = new QLabel(tr("Trying to set up password creation settings...\n"
                                                "Testing for optimal settings for your system.\n"
                                                "This might take several minutes"), this);

    this->m_layout = new QVBoxLayout(this);
    this->setLayout(this->m_layout);
    m_layout->addWidget(this->m_messageLabel);

    m_messageLabel->setAlignment(Qt::AlignCenter);


}


int SettingsWindow::run()
{
    this->show();

    QThread *thread = QThread::create([this]() {
        //create the settings
        int ret = create_key_derivation_settings();

        //we don't touch the widgets from other threads
        //so we need to use invokeMethod
        QMetaObject::invokeMethod(this, [this,ret]() {
            if (ret == 0) {
                m_messageLabel->setText(tr("Password creation settings created successfully."));
            }
            else {
                m_messageLabel->setText(tr("Password creation failed."));
            }
        }, Qt::QueuedConnection);
    });

    connect(thread, &QThread::finished, thread, &QThread::deleteLater);
    connect(thread, &QThread::finished, this, &SettingsWindow::onSettingCreation);

    thread->start();
    return 0;
}

void SettingsWindow::onSettingCreation()
{
    emit settingsCreated();
}