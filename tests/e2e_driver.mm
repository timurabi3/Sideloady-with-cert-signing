// e2e_driver.mm — TEST BUILDS ONLY (tests/run_e2e.py adds it with
// SLCERT_TEST_DRY_INSTALL, which also makes the engine refuse any run that could
// reach a device). Drives the real GUI in-process and records what happens.
#import <Cocoa/Cocoa.h>
#include <dlfcn.h>
#include <execinfo.h>
#include <signal.h>
#include <unistd.h>
#import "slcert_engine.h"
#include "qt_min.h"

static FILE *g_log;
static NSString *g_out;
#define E2E(...) do { fprintf(g_log, __VA_ARGS__); fputc('\n', g_log); fflush(g_log); } while (0)

static void after(double s, dispatch_block_t b) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(s * NSEC_PER_SEC)), dispatch_get_main_queue(), b);
}
template <typename F> static F qtSymbol(const char *name) { return (F)dlsym(RTLD_DEFAULT, name); }

static QWidget *findWidget(const char *cls, NSString *text) {
    QList<QWidget *> w = QApplication::allWidgets();
    for (int i = 0; i < w.size(); i++) {
        QWidget *q = w.at_ptr(i);
        if (!qtClassIs(q, cls)) continue;
        std::string t;
        if (!strcmp(cls, "QGroupBox")) t = static_cast<QGroupBox *>(q)->title().toStdString();
        else if (!strcmp(cls, "QPushButton") || !strcmp(cls, "QCheckBox")) t = static_cast<QAbstractButton *>(q)->text().toStdString();
        else return q;
        if (!text || [@(t.c_str()) hasPrefix:text]) return q;
    }
    return nullptr;
}

struct QVariantBuf { char storage[32]; ~QVariantBuf() __asm__("__ZN8QVariantD1Ev"); bool toBool() const __asm__("__ZNK8QVariant6toBoolEv"); };
extern "C" QVariantBuf qt_property(const QObject *, const char *) __asm__("__ZNK7QObject8propertyEPKc");
static bool isEnabled(QWidget *w) { return w && qt_property(w, "enabled").toBool(); }

struct QPixmapBuf { char storage[64]; ~QPixmapBuf() __asm__("__ZN7QPixmapD1Ev"); };
extern "C" QPixmapBuf qt_grab(QWidget *, const QRect &) __asm__("__ZN7QWidget4grabERK5QRect");
extern "C" bool qt_pixmap_save(const QPixmapBuf *, const QString &, const char *, int)
    __asm__("__ZNK7QPixmap4saveERK7QStringPKci");

static QWidget *mainWindow() {
    QWidget *box = findWidget("QGroupBox", @"Sign with Apple Developer Certificate");
    return box ? box->window() : nullptr;
}
static void screenshot(NSString *name) {
    QWidget *win = mainWindow();
    if (!win) return;
    QRect all = {0, 0, -2, -2};
    QPixmapBuf shot = qt_grab(win, all);
    NSString *path = [g_out stringByAppendingPathComponent:name];
    QRect g = win->frameGeometry();
    bool ok = qt_pixmap_save(&shot, QString::fromUtf8(path.UTF8String), "PNG", 100);
    E2E("screenshot %s saved=%d window=%dx%d", name.UTF8String, ok, g.x2 - g.x1 + 1, g.y2 - g.y1 + 1);
}

static void bannerAndState(const char *when) {
    QWidget *box = findWidget("QGroupBox", @"Sign with Apple Developer Certificate");
    NSString *banner = @"";
    if (box) {
        QList<QWidget *> w = QApplication::allWidgets();
        for (int i = 0; i < w.size(); i++) {
            QWidget *q = w.at_ptr(i);
            if (qtClassIs(q, "QLabel") && q->window() == box->window()) {
                std::string t = static_cast<QLabel *>(q)->text().toStdString();
                if (t.find("Active") != std::string::npos || t.find("Paused") != std::string::npos ||
                    t.find("tick") != std::string::npos || t.find("Ad-hoc") != std::string::npos ||
                    t.find("Drag") == 0 || t.find("✗") == 0) {
                    banner = @(t.c_str());
                }
            }
        }
    }
    QWidget *start = findWidget("QPushButton", @"&Start");
    E2E("[%s] signMode=%lld startEnabled=%d banner=\"%s\"", when, (long long)SLGetSignMode(), isEnabled(start), banner.UTF8String);
}

static void logCertificateMenu() {
    NSMenu *menu = [NSApp.mainMenu itemWithTitle:@"Certificate Signing"].submenu;
    NSMutableArray<NSString *> *titles = [NSMutableArray array];
    for (NSMenuItem *item in menu.itemArray) {
        if (item.isSeparatorItem) continue;
        [titles addObject:item.state == NSControlStateValueOn ? [item.title stringByAppendingString:@" [on]"] : item.title];
    }
    E2E("menu 'Certificate Signing': %s", titles.count ? [titles componentsJoinedByString:@" | "].UTF8String : "MISSING");
}

static void click(NSString *cls, NSString *text) {
    QWidget *w = findWidget(cls.UTF8String, text);
    E2E("click %s '%s' -> %s", cls.UTF8String, text.UTF8String, w ? "ok" : "MISSING");
    if (w) static_cast<QAbstractButton *>(w)->click();
}

static void openIpa() {
    typedef void (*Ctor)(void *, const QString &);
    typedef void (*Dtor)(void *);
    static char storage[256] __attribute__((aligned(16)));
    QString path = QString::fromUtf8(getenv("SLCERT_TEST_IPA"));
    qtSymbol<Ctor>("_ZN14QFileOpenEventC1ERK7QString")(storage, path);
    QCoreApplication::sendEvent(qt_core_application_self, (QEvent *)storage);
    qtSymbol<Dtor>("_ZN14QFileOpenEventD1Ev")(storage);
    E2E("opened test IPA");
}

static void applyOptions() {
    for (NSString *label in @[ @"Enable &File Sharing", @"Change app &name:" ]) {
        QWidget *box = findWidget("QCheckBox", label);
        if (box && !static_cast<QAbstractButton *>(box)->isChecked()) static_cast<QAbstractButton *>(box)->click();
        E2E("option %s %s", label.UTF8String, box ? "set" : "MISSING");
    }
    QList<QWidget *> w = QApplication::allWidgets();
    for (int i = 0; i < w.size(); i++) {
        QWidget *q = w.at_ptr(i);
        if (qtClassIs(q, "QLineEdit") && static_cast<QLineEdit *>(q)->text().toStdString() == "SLCertProbe") {
            static_cast<QLineEdit *>(q)->setText(QString::fromUtf8("CertRenamed"));
            E2E("renamed app field");
        }
    }
}

static void acceptExportDialog(int tries) {
    QList<QWidget *> w = QApplication::allWidgets();
    for (int i = 0; i < w.size(); i++) {
        QWidget *d = w.at_ptr(i);
        if (qtClassIs(d, "QFileDialog") && d->isVisibleTo(nullptr)) {
            NSString *target = [g_out stringByAppendingPathComponent:@"export-signed.ipa"];
            qtSymbol<void (*)(void *, const QString &)>("_ZN11QFileDialog10selectFileERK7QString")(d, QString::fromUtf8(target.UTF8String));
            E2E("export dialog shown: choosing the target");
            after(1.0, ^{ qtSymbol<void (*)(void *, int)>("_ZN7QDialog4doneEi")(d, 1); E2E("export dialog accepted"); });
            return;
        }
    }
    if (tries > 0) after(0.5, ^{ acceptExportDialog(tries - 1); });
    else E2E("no export dialog");
}

static void waitForRun(int tries, dispatch_block_t then) {
    if ([NSFileManager.defaultManager fileExistsAtPath:[g_out stringByAppendingPathComponent:@"run-finished.txt"]]) {
        E2E("sideload run finished");
        after(4.0, then);
        return;
    }
    if (tries > 0) after(0.5, ^{ waitForRun(tries - 1, then); });
    else { E2E("TIMEOUT waiting for the sideload run"); then(); }
}

static void selectMacTarget() {
    QList<QWidget *> all = QApplication::allWidgets();
    for (int i = 0; i < all.size(); i++) {
        QWidget *q = all.at_ptr(i);
        if (!qtClassIs(q, "QComboBox")) continue;
        QComboBox *combo = static_cast<QComboBox *>(q);
        for (int j = 0; j < combo->count(); j++) {
            if (combo->itemText(j).toStdString().find("Apple Silicon") == 0) {
                qtSymbol<void (*)(void *, int)>("_ZN9QComboBox15setCurrentIndexEi")(combo, j);
                E2E("target set to this Mac");
                return;
            }
        }
    }
    E2E("this Mac is not offered as a target");
}

static void quit() {
    E2E("done");
    [NSApp terminate:nil];
    after(3, ^{ _exit(0); });
}

static void runScenario(NSString *scenario) {
    bannerAndState("startup");
    screenshot(@"1-collapsed.png");
    click(@"QPushButton", @"Ad&vanced Options");
    after(1.5, ^{
        bannerAndState("advanced-open");
        screenshot(@"2-advanced.png");
        if ([scenario isEqual:@"toggle"]) {
            QWidget *box = findWidget("QGroupBox", @"Sign with Apple Developer Certificate");
            void (*setChecked)(void *, bool) = qtSymbol<void (*)(void *, bool)>("_ZN9QGroupBox10setCheckedEb");
            openIpa();  // with an app loaded, Start must follow the toggle
            after(6.0, ^{
            bannerAndState("app loaded, ticked (expect startEnabled=1, no Apple ID)");
            setChecked(box, false);
            after(1.5, ^{
                bannerAndState("unticked (expect signMode 3)");
                screenshot(@"3-unticked.png");
                setChecked(box, true);
                after(1.5, ^{
                    bannerAndState("ticked again (expect signMode 0)");
                    SLSetSignMode(SLSignModeAppleID);  // = user picks 'Apple ID Sideload' in Settings
                    after(1.5, ^{
                        bannerAndState("user chose Apple ID (expect paused, signMode 3)");
                        screenshot(@"4-paused.png");
                        setChecked(box, false);
                        after(1.2, ^{
                            setChecked(box, true);
                            after(1.5, ^{ bannerAndState("re-ticked (expect signMode 0)"); quit(); });
                        });
                    });
                });
            });
            });
            return;
        }
        if ([scenario isEqual:@"panel"]) {
            logCertificateMenu();
            quit();
            return;
        }
        if ([scenario hasSuffix:@"export"]) {
            SLSetSignMode(SLSignModeExport);  // = Settings → Export IPA
            E2E("selected Export IPA mode");
        }
        openIpa();
        after(6.0, ^{
            if (![scenario isEqual:@"nomods"]) applyOptions();
            after(1.5, ^{
                if ([scenario hasPrefix:@"mac"]) selectMacTarget();
                QList<QWidget *> all = QApplication::allWidgets();
                for (int i = 0; i < all.size(); i++) {
                    QWidget *q = all.at_ptr(i);
                    if (qtClassIs(q, "QComboBox") && static_cast<QComboBox *>(q)->count() > 0) {
                        E2E("selected device: %s", static_cast<QComboBox *>(q)->currentText().toStdString().c_str());
                        break;
                    }
                }
                bannerAndState("before-start");
                screenshot(@"3-ready.png");
                click(@"QPushButton", @"&Start");
                if ([scenario hasSuffix:@"export"]) after(1.0, ^{ acceptExportDialog(240); });
                waitForRun(2400, ^{
                    bannerAndState("after-run");
                    screenshot(@"4-after-run.png");
                    quit();
                });
            });
        });
    });
}

// Native stack for abort()s: Go's own trace stops at the cgo boundary.
static void crashBacktrace(int sig) {
    void *frames[64];
    const int n = backtrace(frames, 64);
    dprintf(2, "\n=== E2E native backtrace (signal %d) ===\n", sig);
    backtrace_symbols_fd(frames, n, 2);
    dprintf(2, "=== end native backtrace ===\n");
    signal(sig, SIG_DFL);
    raise(sig);
}
static void installCrashBacktrace() {
    struct sigaction sa = {};
    sa.sa_handler = crashBacktrace;
    sa.sa_flags = SA_ONSTACK;  // required alongside the Go runtime
    sigaction(SIGABRT, &sa, nullptr);
}

static void waitForPanel(int tries) {
    if (NSApp && mainWindow() && findWidget("QPushButton", @"&Start")) {
        E2E("panel ready");
        installCrashBacktrace();
        after(4.0, ^{ runScenario(@(getenv("SLCERT_E2E_SCENARIO") ?: "panel")); });
        return;
    }
    if (tries > 0) after(0.5, ^{ waitForPanel(tries - 1); });
    else { E2E("panel never appeared"); _exit(3); }
}

__attribute__((constructor)) static void SLCertE2EInit(void) {
    const char *logPath = getenv("SLCERT_E2E_LOG");
    if (!logPath) return;
    g_log = fopen(logPath, "w");
    g_out = @(getenv("SLCERT_TEST_OUT") ?: "/tmp");
    E2E("e2e driver loaded");
    dispatch_async(dispatch_get_main_queue(), ^{
        // Non-native dialogs let the test accept the export prompt in-process.
        qtSymbol<void (*)(int, bool)>("_ZN16QCoreApplication12setAttributeEN2Qt20ApplicationAttributeEb")(23, true);
        waitForPanel(900);
    });
}
