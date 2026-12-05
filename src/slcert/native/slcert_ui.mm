// slcert_ui.mm — the "Apple Developer Certificate" panel inside Advanced Options,
// plus the "Certificate Signing" menu. Ported from the 0.72 proxy; Sideloadly
// 0.80 still uses Qt 5.15 widgets, including the "Tweak Injection" group box.
//
// Window sizing: let the host do it. Never resize or unlock the main window; the
// certificate box only mirrors the Tweak Injection show/hide so the host's own
// fit includes it, and keeps a fixed height of its own.
#import <Cocoa/Cocoa.h>
#import "slcert_cert.h"
#import "slcert_engine.h"
#import "slcert_ui.h"
#include "qt_min.h"

static QGroupBox *g_box = nullptr;
static QGroupBox *g_tweakBox = nullptr;
static QWidget *g_mainWindow = nullptr;
static QLabel *g_banner = nullptr, *g_measure = nullptr, *g_lblP12 = nullptr, *g_lblProv = nullptr, *g_lblPass = nullptr;
static QLineEdit *g_p12 = nullptr, *g_prov = nullptr, *g_pass = nullptr;
static QPushButton *g_btnP12 = nullptr, *g_btnProv = nullptr, *g_btnApply = nullptr, *g_btnClear = nullptr;
static QAbstractButton *g_refreshBox = nullptr;  // host checkbox whose handler re-runs Start validation
static int g_bannerH = 0, g_boxH = 0;
static BOOL g_weSwitched = NO;  // we moved the host from Apple ID to Normal Install
static BOOL g_inEffect = NO;    // the certificate has been in effect since it was ticked
static BOOL g_paused = NO;      // the user switched back to Apple ID in Settings
static NSMenuItem *g_toggleItem = nil;
static NSMenuItem *g_bundleItem = nil;

static const int kRowH = 24, kBanner1H = 24, kBanner2H = 40, kBannerFitW = 526;
static const int kPadX = 8, kPadTop = 3, kPadBottom = 3, kGap = 2, kHGap = 6, kLabelW = 110, kMinEditW = 60;
static const int kEventResize = 14, kEventShow = 17, kEventHide = 18, kEventMouseRelease = 3;
static const int kEventDragEnter = 60, kEventDragMove = 61, kEventDrop = 63;

extern "C" void qt_groupbox_set_checkable(QGroupBox *, bool) __asm__("__ZN9QGroupBox12setCheckableEb");
extern "C" void qt_groupbox_set_checked(QGroupBox *, bool) __asm__("__ZN9QGroupBox10setCheckedEb");
extern "C" bool qt_groupbox_is_checked(const QGroupBox *) __asm__("__ZNK9QGroupBox9isCheckedEv");

static QString QS(NSString *s) { return QString::fromUtf8(s.UTF8String ?: ""); }
static NSString *NS(const QString &s) { return [NSString stringWithUTF8String:s.toStdString().c_str()] ?: @""; }

static QRect makeRect(int x, int y, int w, int h) {
    QRect r = {x, y, x + w - 1, y + h - 1};
    return r;
}

static void applyBoxHeight() {
    if (!g_box) return;
    int ml = 0, mt = 0, mr = 0, mb = 0;
    g_box->getContentsMargins(&ml, &mt, &mr, &mb);
    const int h = mt + kPadTop + g_bannerH + kGap + 3 * kRowH + 2 * kGap + kPadBottom + mb;
    if (h == g_boxH) return;
    g_boxH = h;
    g_box->setMinimumSize(0, h);
    g_box->setMaximumSize(16777215, h);
}

// Explicit geometry: macOS gives QLabel/QLineEdit 12pt-taller layout cells.
static void layoutPanel() {
    if (!g_box || !g_banner) return;
    const QRect gf = g_box->frameGeometry();
    const int boxW = gf.x2 - gf.x1 + 1;
    if (boxW < 300) return;
    int ml = 0, mt = 0, mr = 0, mb = 0;
    g_box->getContentsMargins(&ml, &mt, &mr, &mb);
    const int x0 = ml + kPadX, w = boxW - ml - mr - 2 * kPadX;
    int y = mt + kPadTop;
    g_banner->setGeometry(makeRect(x0, y, w, g_bannerH));
    y += g_bannerH + kGap;
    auto row = [&](QWidget *caption, QWidget *edit, QPushButton *a, QPushButton *b) {
        int right = x0 + w;
        if (b) {
            const int bw = b->sizeHint().wd;
            b->setGeometry(makeRect(right - bw, y, bw, kRowH));
            right -= bw + kHGap;
        }
        const int aw = a->sizeHint().wd;
        a->setGeometry(makeRect(right - aw, y, aw, kRowH));
        right -= aw + kHGap;
        caption->setGeometry(makeRect(x0, y, kLabelW, kRowH));
        const int ex = x0 + kLabelW + kHGap;
        edit->setGeometry(makeRect(ex, y, MAX(kMinEditW, right - ex), kRowH));
        y += kRowH + kGap;
    };
    row(g_lblP12, g_p12, g_btnP12, nullptr);
    row(g_lblProv, g_prov, g_btnProv, nullptr);
    row(g_lblPass, g_pass, g_btnApply, g_btnClear);
}

static const char *bannerStyle(SLBannerState state) {
    switch (state) {
        case SLBannerActive: return "QLabel { border: 1px dashed #2ecc71; border-radius: 5px; padding: 2px 6px; color: #2ecc71; font-weight: 600; }";
        case SLBannerStaged:
        case SLBannerNeedPassword: return "QLabel { border: 1px dashed #f39c12; border-radius: 5px; padding: 2px 6px; color: #f39c12; font-weight: 600; }";
        case SLBannerError: return "QLabel { border: 1px dashed #e74c3c; border-radius: 5px; padding: 2px 6px; color: #e74c3c; font-weight: 600; }";
        default: return "QLabel { border: 1px dashed #3a86ff; border-radius: 5px; padding: 2px 6px; }";
    }
}

static void setBanner(NSString *text, SLBannerState state) {
    if (!g_banner) return;
    static NSString *last = nil;
    NSString *key = [NSString stringWithFormat:@"%ld|%@", (long)state, text];
    if ([key isEqualToString:last]) return;
    last = key;
    const QString style = QString::fromUtf8(bannerStyle(state));
    g_banner->setStyleSheet(style);
    g_measure->setStyleSheet(style);
    g_measure->setText(QS(text));
    const int needed = g_measure->sizeHint().wd;
    const int lines = (needed > 0 && needed <= kBannerFitW) ? 1 : 2;
    NSString *shown = text;
    BOOL elided = NO;
    const int twoLines = 2 * kBannerFitW - 70;
    if (needed > twoLines && text.length > 8) {
        NSUInteger keep = MAX((NSUInteger)8, (NSUInteger)((double)text.length * twoLines / needed));
        if (keep < text.length) {
            NSRange safe = [text rangeOfComposedCharacterSequencesForRange:NSMakeRange(0, keep)];
            shown = [[text substringWithRange:safe] stringByAppendingString:@"…"];
            elided = YES;
        }
    }
    g_banner->setText(QS(shown));
    g_banner->setToolTip(QS(elided ? text : @""));
    const int h = lines == 1 ? kBanner1H : kBanner2H;
    if (h != g_bannerH) {
        g_bannerH = h;
        applyBoxHeight();
        layoutPanel();
    }
}

static void renderBanner() {
    SLCertStore *store = SLCertStore.shared;
    SLSignMode mode = SLGetSignMode();
    if (!SLEngineReady()) {
        setBanner(@"✗ Certificate engine not available for this Sideloadly build — signing disabled.", SLBannerError);
        return;
    }
    if (store.statusState == SLBannerActive) {
        if (!store.signingEnabled) {
            setBanner(@"Certificate loaded — tick the box above to sign with it (no Apple ID).", SLBannerIdle);
            return;
        }
        if (mode == SLSignModeAppleID) {
            setBanner(@"⏸ Paused: Settings → Signing Mode is 'Apple ID Sideload'. Untick and tick the box to resume.", SLBannerStaged);
            return;
        }
        if (mode == SLSignModeAdHoc) {
            setBanner(@"⏸ Ad-hoc sign mode: the certificate is not used.", SLBannerStaged);
            return;
        }
    }
    setBanner(store.statusText, store.statusState);
}

/// Re-run the host's Start-button validation (it reads the signing mode) by
/// clicking "Change app version" twice: its handler only stores the flag, enables
/// its text field and re-validates, so everything ends exactly as before. (Not
/// every checkbox re-validates; "custom entitlements" even opens a Patreon alert.)
static void refreshStartButton() {
    if (!g_refreshBox) return;
    g_refreshBox->click();
    g_refreshBox->click();
}

/// Ticked certificate => Normal Install (no Apple ID). A later switch to Apple ID
/// in Settings is the user's choice: pause instead of forcing it back.
static void syncSignMode() {
    if (!SLEngineReady()) return;
    SLCertStore *store = SLCertStore.shared;
    const BOOL wanted = store.signingEnabled && store.statusState == SLBannerActive;
    const SLSignMode mode = SLGetSignMode();
    if (wanted) {
        if (mode == SLSignModeAppleID) {
            if (g_inEffect) {
                g_inEffect = g_weSwitched = NO;
                g_paused = YES;
                refreshStartButton();
            } else if (!g_paused) {
                SLSetSignMode(SLSignModeNormalInstall);
                g_inEffect = g_weSwitched = YES;
                refreshStartButton();
            }
        } else if (mode == SLSignModeNormalInstall || mode == SLSignModeExport) {
            g_inEffect = YES;
            g_paused = NO;
        }
        return;
    }
    if (g_weSwitched && mode == SLSignModeNormalInstall) {
        SLSetSignMode(SLSignModeAppleID);
        refreshStartButton();
    }
    g_weSwitched = g_inEffect = NO;
}

static void refreshUi() {
    if (!g_box) return;
    SLCertStore *store = SLCertStore.shared;
    [store refreshStatus];
    if (g_p12 && ![NS(g_p12->text()) isEqualToString:store.stagedP12]) g_p12->setText(QS(store.stagedP12));
    if (g_prov && ![NS(g_prov->text()) isEqualToString:store.stagedProv]) g_prov->setText(QS(store.stagedProv));
    const bool checked = store.signingEnabled;
    if (qt_groupbox_is_checked(g_box) != checked) qt_groupbox_set_checked(g_box, checked);
    if (g_toggleItem) g_toggleItem.state = checked ? NSControlStateValueOn : NSControlStateValueOff;
    if (g_bundleItem) g_bundleItem.state = [store.bundleIDMode isEqual:@"match_profile"] ? NSControlStateValueOn : NSControlStateValueOff;
    syncSignMode();
    renderBanner();
}

static void setSigningEnabled(BOOL enabled) {
    SLCertStore.shared.signingEnabled = enabled;
    g_paused = NO;
    refreshUi();  // syncSignMode applies or reverts the mode
}

// A checkable QGroupBox disables its children when unticked; certificates must
// stay editable either way.
static void keepChildrenEnabled() {
    QWidget *children[] = {g_banner, g_lblP12, g_p12, g_btnP12, g_lblProv, g_prov, g_btnProv, g_lblPass, g_pass, g_btnApply, g_btnClear};
    for (QWidget *w : children) {
        if (w) w->setEnabled(true);
    }
}

/// The group box title checkbox is the on/off switch; poll it (and the sign mode).
static void tick() {
    if (!g_box) return;
    const bool checked = qt_groupbox_is_checked(g_box);
    if (checked != (bool)SLCertStore.shared.signingEnabled) {
        setSigningEnabled(checked);
        keepChildrenEnabled();
        return;
    }
    keepChildrenEnabled();
    syncSignMode();
    renderBanner();
}

static void stagePaths(NSArray<NSString *> *paths) {
    if (!paths.count) return;
    NSString *password = g_pass ? NS(g_pass->text()) : @"";
    [SLCertStore.shared stagePaths:paths password:password.length ? password : nil];
    g_paused = NO;
    g_inEffect = NO;
    refreshUi();
}

static NSArray<NSString *> *choosePaths(NSString *title, NSString *prompt, NSArray<NSString *> *types, BOOL folders) {
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.title = title;
    panel.message = title;
    panel.prompt = prompt;
    panel.canChooseFiles = YES;
    panel.canChooseDirectories = folders;
    panel.allowsMultipleSelection = folders;
    if (types) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        panel.allowedFileTypes = types;
#pragma clang diagnostic pop
    }
    if ([panel runModal] != NSModalResponseOK) return @[];
    return [panel.URLs valueForKey:@"path"];
}

static void uploadBundle() {
    stagePaths(choosePaths(@"Choose a folder with .p12 + .mobileprovision (+ optional PASSWORD.txt), or select the files",
                           @"Load Certificate", nil, YES));
}

static void showAlert(NSString *title, NSString *text) {
    NSAlert *alert = [NSAlert new];
    alert.messageText = title;
    alert.informativeText = text;
    [alert runModal];
}

class SLCertEventFilter : public QObject {
public:
    SLCertEventFilter() : QObject(nullptr) {}
    bool eventFilter(QObject *watched, QEvent *event) override {
        if (!event) return false;
        const int type = event->type();
        if (watched == g_box && type == kEventResize) {
            applyBoxHeight();
            layoutPanel();
            return false;
        }
        // Mirror the host's Advanced toggle synchronously, before it fits the window.
        if (watched == g_tweakBox && (type == kEventShow || type == kEventHide)) {
            if (!(event->flags & 0x02) && g_box) g_box->setVisible(type == kEventShow);  // 0x02: spontaneous
            return false;
        }
        const bool ours = watched == g_box || watched == g_banner || watched == g_p12 || watched == g_prov || watched == g_pass;
        if (ours && (type == kEventDragEnter || type == kEventDragMove || type == kEventDrop)) {
            QDropEvent *drop = static_cast<QDropEvent *>(event);
            const QMimeData *mime = drop->mimeData();
            if (!mime || !mime->hasUrls()) return false;
            drop->acceptProposedAction();
            if (type == kEventDrop) {
                QListQUrl urls = mime->urls();
                NSMutableArray<NSString *> *paths = [NSMutableArray array];
                for (int i = 0; i < urls.size(); i++) {
                    NSString *path = NS(urls.urlAt(i)->toLocalFile());
                    if (path.length) [paths addObject:path];
                }
                NSArray *copy = [paths copy];
                dispatch_async(dispatch_get_main_queue(), ^{ stagePaths(copy); });
            }
            return true;
        }
        if (type == kEventMouseRelease) {
            if (watched == g_btnP12) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    stagePaths(choosePaths(@"Select Apple Developer Certificate (.p12 / .pfx)", @"Select .p12", @[ @"p12", @"pfx" ], NO));
                });
            } else if (watched == g_btnProv) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    stagePaths(choosePaths(@"Select Provisioning Profile (.mobileprovision)", @"Select Profile",
                                           @[ @"mobileprovision", @"provisionprofile" ], NO));
                });
            } else if (watched == g_btnApply) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    NSString *password = NS(g_pass->text());
                    [SLCertStore.shared applyP12:NS(g_p12->text()) provision:NS(g_prov->text())
                                        password:password.length ? password : nil];
                    g_paused = NO;
                    g_inEffect = NO;
                    refreshUi();
                });
            } else if (watched == g_btnClear) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    g_pass->setText(QString::fromUtf8(""));
                    [SLCertStore.shared clear];
                    refreshUi();
                });
            }
        }
        return false;
    }
};

static BOOL injectPanel() {
    if (g_box) return YES;
    QList<QWidget *> widgets = QApplication::allWidgets();
    QGroupBox *tweak = nullptr;
    for (int i = 0; i < widgets.size(); i++) {
        QWidget *w = widgets.at_ptr(i);
        if (qtClassIs(w, "QGroupBox") && static_cast<QGroupBox *>(w)->title().toStdString() == "Tweak Injection") {
            tweak = static_cast<QGroupBox *>(w);
            break;
        }
    }
    if (!tweak) return NO;
    QWidget *container = nullptr;
    QBoxLayout *layout = nullptr;
    int index = -1;
    for (int i = 0; i < widgets.size() && !container; i++) {
        QWidget *w = widgets.at_ptr(i);
        QLayout *l = w ? w->layout() : nullptr;
        if (l && (index = l->indexOf(tweak)) >= 0) {
            container = w;
            layout = static_cast<QBoxLayout *>(l);
        }
    }
    if (!container || !layout) return NO;
    for (int i = 0; i < widgets.size(); i++) {
        QWidget *w = widgets.at_ptr(i);
        if (qtClassIs(w, "QCheckBox") &&
            static_cast<QAbstractButton *>(w)->text().toStdString() == "Change app vers&ion:") {
            g_refreshBox = static_cast<QAbstractButton *>(w);
        }
    }
    g_tweakBox = tweak;
    g_mainWindow = container->window();
    static SLCertEventFilter *filter = new SLCertEventFilter();
    tweak->installEventFilter(filter);

    g_box = new QGroupBox(QString::fromUtf8("Sign with Apple Developer Certificate (.p12 + .mobileprovision)"), container);
    qt_groupbox_set_checkable(g_box, true);
    qt_groupbox_set_checked(g_box, SLCertStore.shared.signingEnabled);
    g_box->setAcceptDrops(true);
    g_box->installEventFilter(filter);
    g_box->setToolTip(QString::fromUtf8(
        "Ticked: apps are signed with this certificate (no Apple ID). Drag & drop .p12 and .mobileprovision files here."));

    g_banner = new QLabel(QString::fromUtf8(""), g_box, 0);
    g_banner->setWordWrap(true);
    g_banner->setAcceptDrops(true);
    g_banner->installEventFilter(filter);
    g_measure = new QLabel(QString::fromUtf8(""), g_box, 0);  // hidden, only measures text
    g_measure->setVisible(false);

    g_lblP12 = new QLabel(QString::fromUtf8(".p12 Certificate:"), g_box, 0);
    g_p12 = new QLineEdit(g_box);
    g_p12->setReadOnly(true);
    g_p12->setPlaceholderText(QString::fromUtf8("Drag & drop .p12 file here or click Upload .p12..."));
    g_btnP12 = new QPushButton(QString::fromUtf8("Upload .p12..."), g_box);
    g_lblProv = new QLabel(QString::fromUtf8("Mobileprovision:"), g_box, 0);
    g_prov = new QLineEdit(g_box);
    g_prov->setReadOnly(true);
    g_prov->setPlaceholderText(QString::fromUtf8("Drag & drop .mobileprovision here or click Upload..."));
    g_btnProv = new QPushButton(QString::fromUtf8("Upload .mobileprovision..."), g_box);
    g_lblPass = new QLabel(QString::fromUtf8(".p12 Password:"), g_box, 0);
    g_pass = new QLineEdit(g_box);
    qt_lineedit_set_echo_mode(g_pass, 2);  // QLineEdit::Password
    g_pass->setPlaceholderText(QString::fromUtf8("Enter password (or auto from PASSWORD.txt)"));
    g_btnApply = new QPushButton(QString::fromUtf8("Apply / Verify"), g_box);
    g_btnClear = new QPushButton(QString::fromUtf8("Clear"), g_box);
    QWidget *filtered[] = {g_p12, g_prov, g_pass, g_btnP12, g_btnProv, g_btnApply, g_btnClear};
    for (QWidget *w : filtered) {
        w->installEventFilter(filter);
    }
    g_p12->setAcceptDrops(true);
    g_prov->setAcceptDrops(true);
    g_pass->setAcceptDrops(true);

    g_bannerH = kBanner1H;
    applyBoxHeight();
    layout->insertWidget(index + 1, g_box);
    g_box->setVisible(tweak->isVisibleTo(g_mainWindow));
    layoutPanel();
    refreshUi();
    keepChildrenEnabled();
    NSLog(@"[SLCert] certificate panel added below Tweak Injection");
    return YES;
}

@interface SLCertMenu : NSObject
@end

@implementation SLCertMenu
- (void)upload:(id)sender {
    uploadBundle();
}
- (void)inspect:(id)sender {
    NSArray<SLCertProfile *> *profiles = SLCertStore.shared.allProfiles;
    if (!profiles.count) {
        showAlert(@"Certificate Signing", @"No certificate bundles currently configured.");
        return;
    }
    NSMutableArray *lines = [NSMutableArray array];
    for (SLCertProfile *p in profiles) {
        [lines addObject:[p.describe stringByAppendingFormat:@"\n  Bundle ID mode: %@", SLCertStore.shared.bundleIDMode]];
    }
    showAlert(@"Apple Developer Certificates", [lines componentsJoinedByString:@"\n\n"]);
}
- (void)toggleSigning:(id)sender {
    setSigningEnabled(!SLCertStore.shared.signingEnabled);
}
- (void)toggleBundleMode:(id)sender {
    SLCertStore *store = SLCertStore.shared;
    store.bundleIDMode = [store.bundleIDMode isEqual:@"keep_original"] ? @"match_profile" : @"keep_original";
    refreshUi();
    showAlert(@"Certificate Signing", [NSString stringWithFormat:@"Bundle ID mode: %@", store.bundleIDMode]);
}
@end

static void addMenu() {
    static SLCertMenu *target;
    NSMenu *main = NSApp.mainMenu;
    if (!main || [main indexOfItemWithTitle:@"Certificate Signing"] != -1) return;
    if (!target) target = [SLCertMenu new];
    NSMenuItem *root = [[NSMenuItem alloc] initWithTitle:@"Certificate Signing" action:nil keyEquivalent:@""];
    NSMenu *menu = [[NSMenu alloc] initWithTitle:@"Certificate Signing"];
    NSMenuItem * (^add)(NSString *, SEL, NSString *) = ^(NSString *title, SEL action, NSString *key) {
        NSMenuItem *item = [[NSMenuItem alloc] initWithTitle:title action:action keyEquivalent:key];
        item.target = target;
        if (key.length) item.keyEquivalentModifierMask = NSEventModifierFlagCommand | NSEventModifierFlagShift;
        [menu addItem:item];
        return item;
    };
    add(@"Upload / Configure .p12 + .mobileprovision...", @selector(upload:), @"u");
    add(@"Inspect Active Certificate & Profile...", @selector(inspect:), @"i");
    [menu addItem:NSMenuItem.separatorItem];
    g_toggleItem = add(@"Sign with Certificate (no Apple ID)", @selector(toggleSigning:), @"");
    g_bundleItem = add(@"Match Profile Bundle ID (off: keep original)", @selector(toggleBundleMode:), @"");
    root.submenu = menu;
    [main addItem:root];
    refreshUi();
}

static void waitForWindow(int attempts) {
    if (NSApp && injectPanel()) {
        addMenu();
        [NSTimer scheduledTimerWithTimeInterval:0.5 repeats:YES block:^(NSTimer *timer) {
            tick();
            addMenu();
        }];
        return;
    }
    if (attempts <= 0) {
        NSLog(@"[SLCert] Advanced Options panel not found; certificate UI not added");
        return;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        waitForWindow(attempts - 1);
    });
}

void SLStartCertificateUI(void) {
    // The first launch of a new build can sit in Rosetta translation for minutes.
    dispatch_async(dispatch_get_main_queue(), ^{ waitForWindow(1500); });
}
