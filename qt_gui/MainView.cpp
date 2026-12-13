#include "MainView.h"


MainView::MainView(bool onlyVerify, QWidget *parent):QWidget(parent)
{
    this->onlyVerify = onlyVerify;
    this->m_verifyWindow = nullptr;

    if (onlyVerify) this->m_interface = nullptr;
    else this->m_interface = new MainInterface();
}