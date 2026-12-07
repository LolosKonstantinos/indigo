#ifndef QT_GUI_GLOBAL_H
#define QT_GUI_GLOBAL_H

#include <QtCore/qglobal.h>

#if defined(QT_GUI_LIBRARY)
#define QT_GUI_EXPORT Q_DECL_EXPORT
#else
#define QT_GUI_EXPORT Q_DECL_IMPORT
#endif

#endif // QT_GUI_GLOBAL_H
