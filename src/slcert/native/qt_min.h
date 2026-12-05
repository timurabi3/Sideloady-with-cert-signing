// qt_min.h — minimal, ABI-accurate Qt 5.15 bindings (QtCore / QtGui / QtWidgets).
//
// Sideloadly ships only the Qt frameworks (no headers), so the few symbols we
// need are declared by hand with their mangled names. The dylib is linked
// against the app's own frameworks WITHOUT `-undefined dynamic_lookup`, so a
// symbol that Qt does not export (e.g. inline `width()` / `isVisible()`) fails
// the build instead of crashing at runtime.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <string>

struct QArrayData {
    int ref;
    int size;
    uint32_t alloc : 31;
    uint32_t capacityReserved : 1;
    ptrdiff_t offset;
    static void deallocate(QArrayData *data, size_t objectSize, size_t alignment)
        __asm__("__ZN10QArrayData10deallocateEPS_mm");
};

struct QByteArray {
    QArrayData *d;
    QByteArray() : d(nullptr) {}
    ~QByteArray() {
        if (d && d->ref != -1 && __sync_sub_and_fetch(&d->ref, 1) == 0) {
            QArrayData::deallocate(d, 1, 8);
        }
    }
    std::string toStdString() const {
        if (!d || d->size <= 0) return std::string();
        return std::string(reinterpret_cast<const char *>(d) + d->offset, (size_t)d->size);
    }
};

struct QString {
    QArrayData *d;
    QString() : d(nullptr) {}
    QString(const QString &other) : d(other.d) {
        if (d && d->ref != -1) __sync_add_and_fetch(&d->ref, 1);
    }
    QString &operator=(const QString &other) {
        if (this != &other) {
            if (other.d && other.d->ref != -1) __sync_add_and_fetch(&other.d->ref, 1);
            if (d && d->ref != -1 && __sync_sub_and_fetch(&d->ref, 1) == 0) QArrayData::deallocate(d, 2, 8);
            d = other.d;
        }
        return *this;
    }
    ~QString() {
        if (d && d->ref != -1 && __sync_sub_and_fetch(&d->ref, 1) == 0) QArrayData::deallocate(d, 2, 8);
    }
    static QString fromUtf8_helper(const char *str, int size) __asm__("__ZN7QString15fromUtf8_helperEPKci");
    static QByteArray toUtf8_helper(const QString &str) __asm__("__ZN7QString13toUtf8_helperERKS_");
    static QString fromUtf8(const char *str) {
        if (!str) str = "";
        return fromUtf8_helper(str, (int)strlen(str));
    }
    static QString fromStdString(const std::string &s) { return fromUtf8_helper(s.c_str(), (int)s.size()); }
    std::string toStdString() const {
        if (!d || d->size <= 0) return std::string();
        return toUtf8_helper(*this).toStdString();
    }
};

struct QListData {
    struct Data {
        int ref;
        int alloc;
        int begin;
        int end;
        void *array[1];
    };
    static void dispose(Data *d) __asm__("__ZN9QListData7disposeEPNS_4DataE");
};

struct QUrl {
    void *d;
    ~QUrl() __asm__("__ZN4QUrlD1Ev");
    QString toLocalFile() const __asm__("__ZNK4QUrl11toLocalFileEv");
};

template <typename T>
struct QList {
    QListData::Data *p;
    QList() : p(nullptr) {}
    ~QList() {
        if (p && p->ref != -1 && __sync_sub_and_fetch(&p->ref, 1) == 0) QListData::dispose(p);
    }
    int size() const { return p ? (p->end - p->begin) : 0; }
    T at_ptr(int i) const { return reinterpret_cast<T>(p->array[p->begin + i]); }
};

struct QListQUrl {
    QListData::Data *p;
    QListQUrl() : p(nullptr) {}
    ~QListQUrl() {
        if (p && p->ref != -1 && __sync_sub_and_fetch(&p->ref, 1) == 0) {
            for (int i = 0; i < p->end - p->begin; ++i) {
                reinterpret_cast<QUrl *>(&p->array[p->begin + i])->~QUrl();
            }
            QListData::dispose(p);
        }
    }
    int size() const { return p ? (p->end - p->begin) : 0; }
    const QUrl *urlAt(int i) const { return reinterpret_cast<const QUrl *>(&p->array[p->begin + i]); }
};

struct QSize {
    int wd;
    int ht;
};

// Qt's QRect is four ints: x1, y1, x2, y2 (x2 = x1 + width - 1).
struct QRect {
    int x1, y1, x2, y2;
};

struct QMimeData {
    bool hasUrls() const __asm__("__ZNK9QMimeData7hasUrlsEv");
    QListQUrl urls() const __asm__("__ZNK9QMimeData4urlsEv");
};

struct QEvent {
    void *vptr;
    void *d;
    uint16_t t;
    uint16_t flags;
    int type() const { return (int)t; }
    void accept() { *reinterpret_cast<uint8_t *>(&flags) |= 0x04; }
};

struct QDropEvent : public QEvent {
    // Qt 5.15 layout: +0x38 default action, +0x34 drop action, +0x40 mime data.
    const QMimeData *mimeData() const {
        return *reinterpret_cast<const QMimeData *const *>(reinterpret_cast<const char *>(this) + 0x40);
    }
    void acceptProposedAction() {
        uint32_t defAct = *reinterpret_cast<const uint32_t *>(reinterpret_cast<const char *>(this) + 0x38);
        *reinterpret_cast<uint32_t *>(reinterpret_cast<char *>(this) + 0x34) = defAct;
        accept();
    }
};

struct QMetaObject {
    const char *className() const __asm__("__ZNK11QMetaObject9classNameEv");
};

class QMetaMethod;

class QObject {
public:
    void *d_ptr;
    QObject(QObject *parent = nullptr) __asm__("__ZN7QObjectC2EPS_");
    virtual const QMetaObject *metaObject() const __asm__("__ZNK7QObject10metaObjectEv");
    virtual void *qt_metacast(const char *) __asm__("__ZN7QObject11qt_metacastEPKc");
    virtual int qt_metacall(int, int, void **) __asm__("__ZN7QObject11qt_metacallEN11QMetaObject4CallEiPPv");
    virtual ~QObject() __asm__("__ZN7QObjectD2Ev");
    virtual bool event(QEvent *event) __asm__("__ZN7QObject5eventEP6QEvent");
    virtual bool eventFilter(QObject *watched, QEvent *event) __asm__("__ZN7QObject11eventFilterEPS_P6QEvent");
    virtual void timerEvent(void *event) __asm__("__ZN7QObject10timerEventEP11QTimerEvent");
    virtual void childEvent(void *event) __asm__("__ZN7QObject10childEventEP11QChildEvent");
    virtual void customEvent(QEvent *event) __asm__("__ZN7QObject11customEventEP6QEvent");
    virtual void connectNotify(const QMetaMethod &signal) __asm__("__ZN7QObject13connectNotifyERK11QMetaMethod");
    virtual void disconnectNotify(const QMetaMethod &signal) __asm__("__ZN7QObject16disconnectNotifyERK11QMetaMethod");
    void installEventFilter(QObject *filterObj) __asm__("__ZN7QObject18installEventFilterEPS_");
};

class QLayout;

class QWidget : public QObject {
public:
    char _pad_widget[32];
    QLayout *layout() const __asm__("__ZNK7QWidget6layoutEv");
    void setVisible(bool visible) __asm__("__ZN7QWidget10setVisibleEb");
    void setEnabled(bool on) __asm__("__ZN7QWidget10setEnabledEb");
    void setAcceptDrops(bool on) __asm__("__ZN7QWidget14setAcceptDropsEb");
    void setStyleSheet(const QString &styleSheet) __asm__("__ZN7QWidget13setStyleSheetERK7QString");
    void setToolTip(const QString &tip) __asm__("__ZN7QWidget10setToolTipERK7QString");
    void setMinimumSize(int minw, int minh) __asm__("__ZN7QWidget14setMinimumSizeEii");
    void setMaximumSize(int maxw, int maxh) __asm__("__ZN7QWidget14setMaximumSizeEii");
    void setFixedSize(int w, int h) __asm__("__ZN7QWidget12setFixedSizeEii");
    // NOTE: resize(int,int), width(), height(), isVisible() and isEnabled() are
    // inline in Qt 5.15 (not exported) and must never be declared here.
    QSize sizeHint() const __asm__("__ZNK7QWidget8sizeHintEv");
    QSize minimumSize() const __asm__("__ZNK7QWidget11minimumSizeEv");
    QSize maximumSize() const __asm__("__ZNK7QWidget11maximumSizeEv");
    QRect frameGeometry() const __asm__("__ZNK7QWidget13frameGeometryEv");
    void setGeometry(const QRect &r) __asm__("__ZN7QWidget11setGeometryERK5QRect");
    void getContentsMargins(int *l, int *t, int *r, int *b) const __asm__("__ZNK7QWidget18getContentsMarginsEPiS0_S0_S0_");
    QWidget *window() const __asm__("__ZNK7QWidget6windowEv");
    bool isVisibleTo(const QWidget *ancestor) const __asm__("__ZNK7QWidget11isVisibleToEPKS_");
};

class QLayout : public QObject {
public:
    char _pad_layout[16];
    int indexOf(QWidget *w) const __asm__("__ZNK7QLayout7indexOfEP7QWidget");
};

class QBoxLayout : public QLayout {
public:
    char _pad_box[16];
    void insertWidget(int index, QWidget *w, int stretch = 0, int alignment = 0)
        __asm__("__ZN10QBoxLayout12insertWidgetEiP7QWidgeti6QFlagsIN2Qt13AlignmentFlagEE");
};

class QGroupBox : public QWidget {
public:
    QGroupBox(const QString &title, QWidget *parent = nullptr) __asm__("__ZN9QGroupBoxC1ERK7QStringP7QWidget");
    QString title() const __asm__("__ZNK9QGroupBox5titleEv");
};

class QLabel : public QWidget {
public:
    QLabel(const QString &text, QWidget *parent = nullptr, int f = 0)
        __asm__("__ZN6QLabelC1ERK7QStringP7QWidget6QFlagsIN2Qt10WindowTypeEE");
    QString text() const __asm__("__ZNK6QLabel4textEv");
    void setText(const QString &text) __asm__("__ZN6QLabel7setTextERK7QString");
    void setWordWrap(bool on) __asm__("__ZN6QLabel11setWordWrapEb");
    QSize sizeHint() const __asm__("__ZNK6QLabel8sizeHintEv");
};

class QAbstractButton : public QWidget {
public:
    QString text() const __asm__("__ZNK15QAbstractButton4textEv");
    void setText(const QString &text) __asm__("__ZN15QAbstractButton7setTextERK7QString");
    bool isChecked() const __asm__("__ZNK15QAbstractButton9isCheckedEv");
    void setChecked(bool on) __asm__("__ZN15QAbstractButton10setCheckedEb");
    void click() __asm__("__ZN15QAbstractButton5clickEv");
};

class QPushButton : public QAbstractButton {
public:
    QPushButton(const QString &text, QWidget *parent = nullptr) __asm__("__ZN11QPushButtonC1ERK7QStringP7QWidget");
    QSize sizeHint() const __asm__("__ZNK11QPushButton8sizeHintEv");
};

class QCheckBox : public QAbstractButton {
public:
    QCheckBox(const QString &text, QWidget *parent = nullptr) __asm__("__ZN9QCheckBoxC1ERK7QStringP7QWidget");
    QSize sizeHint() const __asm__("__ZNK9QCheckBox8sizeHintEv");
};

class QLineEdit : public QWidget {
public:
    QLineEdit(QWidget *parent = nullptr) __asm__("__ZN9QLineEditC1EP7QWidget");
    void setText(const QString &text) __asm__("__ZN9QLineEdit7setTextERK7QString");
    QString text() const __asm__("__ZNK9QLineEdit4textEv");
    void setPlaceholderText(const QString &text) __asm__("__ZN9QLineEdit18setPlaceholderTextERK7QString");
    void setReadOnly(bool ro) __asm__("__ZN9QLineEdit11setReadOnlyEb");
};

extern "C" void qt_lineedit_set_echo_mode(QLineEdit *self, int mode)
    __asm__("__ZN9QLineEdit11setEchoModeENS_8EchoModeE");

class QComboBox : public QWidget {
public:
    int count() const __asm__("__ZNK9QComboBox5countEv");
    QString itemText(int index) const __asm__("__ZNK9QComboBox8itemTextEi");
    QString currentText() const __asm__("__ZNK9QComboBox11currentTextEv");
};

struct QApplication {
    static QList<QWidget *> allWidgets() __asm__("__ZN12QApplication10allWidgetsEv");
};

class QMainWindow : public QWidget {
public:
    QWidget *centralWidget() const __asm__("__ZNK11QMainWindow13centralWidgetEv");
};

struct QCoreApplication {
    static bool sendEvent(QObject *receiver, QEvent *event)
        __asm__("__ZN16QCoreApplication9sendEventEP7QObjectP6QEvent");
};
extern QObject *qt_core_application_self __asm__("__ZN16QCoreApplication4selfE");

static inline bool qtClassIs(const QObject *o, const char *name) {
    if (!o || !o->metaObject()) return false;
    const char *cls = o->metaObject()->className();
    return cls && strcmp(cls, name) == 0;
}
