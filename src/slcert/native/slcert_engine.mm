// slcert_engine.mm — certificate signing on top of Sideloadly 0.80's engine.
//
// The Go app reaches its native engine through cgo function-pointer slots in
// __DATA. We swap those 8-byte pointers (after verifying each one), and wrap the
// engine's callback globals. No engine or Go code is rewritten for this.
//
// Protocol (verified by capturing 0.80):
//   frame    = u32 count, count * (u32 length, bytes)
//   dispatch = engine(op, in, inLen, &out, &outLen, runID); op 5 = sideload,
//              rc 0 = success, `out` = error text (released with free()).
//   request  = 20 fields: [0] ipa path, [1] device UDID, [4] Info.plist edits
//              (nested frame), [5] u32 signing mode, [11] upload chunk size,
//              [12] u32 flags (0x2 dynamic upload, 0x4 ignore pre-flight),
//              [17..19] app folders; [6..10,13..15] edit options.
//   ask      = callback(runID, kind, data, len, replyHandle); kind 7 = export
//              path; reply frame = [u32 1][path].
//
// Certificate run: Normal Install  = export with the user's options (unsigned)
//                                    -> zsign -> engine Normal Install of it.
//                  Export IPA      = engine export -> zsign that file in place.
//
// Fail closed: while the panel says the certificate is in effect, a run that
// cannot be signed must fail. For a Mac target Sideloadly passes its own
// "sideloadly-m1-*" folder and installs from Go after the engine succeeds, so a
// "successful" unsigned export would be installed on this Mac.
#import <Cocoa/Cocoa.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <stdlib.h>
#include <string.h>
#include <map>
#include <mutex>
#include <string>
#include <vector>
#import "slcert_cert.h"
#import "slcert_engine.h"

namespace {

constexpr int32_t kOpSideload = 5;
constexpr uint64_t kAskExportPath = 7;
constexpr size_t kRequestFields = 20;
constexpr size_t kFieldIPA = 0;
constexpr size_t kFieldUDID = 1;
constexpr size_t kFieldInfoProps = 4;
constexpr size_t kFieldSignMode = 5;
constexpr size_t kFieldFlags = 12;
constexpr uint32_t kUploadFlags = 0x2 | 0x4;  // user settings that never edit the app
// Edit-option fields and the values Sideloadly sends when no option is enabled.
constexpr size_t kEditCountFields[] = {6, 9, 13};          // u32 0
constexpr size_t kEditStringFields[] = {7, 8, 10, 14, 15};  // empty
const char *const kNothingToExport = "Nothing to export";
const char *const kMacInstallFolder = "sideloadly-m1-";  // Sideloadly's Apple Silicon target

typedef std::vector<std::string> Frame;
struct CallArgs {  // layout of the cgo argument block for dispatch/dispatchRun
    int32_t op;
    int32_t pad;
    uint64_t in, inLen, outPtr, outLenPtr, runID;
    int32_t ret;
};
typedef void (*Wrapper)(void *);
typedef int32_t (*EngineFn)(int32_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef char *(*TopOfStackFn)(void);
typedef uint64_t (*Callback)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

NSDictionary *g_off = nil;
intptr_t g_slide = 0;
bool g_ready = false;
int64_t *g_signMode = nullptr;
EngineFn g_engine = nullptr;
TopOfStackFn g_topOfStack = nullptr;
Wrapper o_dispatchRun, o_registerRun, o_replyTo, o_stopRun;
Wrapper g_disposeof;  // the engine's own result release (not replaced)
Callback o_progress, o_ask;

struct RunState {
    std::string stagePrefix;      // renames the engine's stages during the final install
    std::string autoExportPath;   // answer the export question with this (phase 1)
    bool watchExportPath = false; // remember where the user saves (Export IPA mode)
    uint64_t pendingHandle = 0;
    std::string chosenExportPath;
    bool cancelled = false;
};
std::mutex g_mutex;
std::map<uint64_t, RunState> g_runs;

uint64_t runtimeAddr(NSNumber *staticVA) { return staticVA.unsignedLongLongValue + g_slide; }

bool decodeFrame(const uint8_t *data, size_t len, Frame &out) {
    if (!data || len < 4) return false;
    uint32_t count;
    memcpy(&count, data, 4);
    if (count > 4096) return false;
    size_t off = 4;
    out.clear();
    for (uint32_t i = 0; i < count; i++) {
        uint32_t n;
        if (off + 4 > len) return false;
        memcpy(&n, data + off, 4);
        off += 4;
        if (off + n > len) return false;
        out.emplace_back(reinterpret_cast<const char *>(data + off), n);
        off += n;
    }
    return off == len;
}

std::string encodeFrame(const Frame &fields) {
    auto u32 = [](std::string &s, uint32_t v) { s.append(reinterpret_cast<const char *>(&v), 4); };
    std::string out;
    u32(out, (uint32_t)fields.size());
    for (const std::string &f : fields) {
        u32(out, (uint32_t)f.size());
        out += f;
    }
    return out;
}

std::string u32Field(uint32_t v) { return std::string(reinterpret_cast<const char *>(&v), 4); }

uint32_t u32Value(const std::string &field) {
    uint32_t v = 0;
    if (field.size() == 4) memcpy(&v, field.data(), 4);
    return v;
}

bool isMacInstall(const Frame &request) {
    for (const std::string &field : request) {
        if (field.find(kMacInstallFolder) != std::string::npos) return true;
    }
    return false;
}

/// Normal Install of an already-signed IPA: nothing may modify it again.
Frame installRequestFor(const Frame &live, const std::string &signedIPA) {
    Frame r = live;
    r[kFieldIPA] = signedIPA;
    r[kFieldInfoProps] = encodeFrame(Frame());
    for (size_t i : kEditCountFields) r[i] = u32Field(0);
    for (size_t i : kEditStringFields) r[i].clear();
    r[kFieldFlags] = u32Field(u32Value(live[kFieldFlags]) & kUploadFlags);
    r[kFieldSignMode] = u32Field(SLSignModeNormalInstall);
    return r;
}

void replyToEngine(uint64_t handle, const std::string &frame) {
    uint64_t args[3] = {handle, (uint64_t)frame.data(), (uint64_t)frame.size()};
    o_replyTo(args);  // this wrapper only forwards (no Go stack adjustment needed)
}

void progress(uint64_t runID, NSString *line) {
    NSLog(@"%@", line);
    if (o_progress) {
        const char *text = line.UTF8String;
        o_progress(runID, (uint64_t)text, strlen(text), 0, 0, 0);
    }
}

/// A signing stage as the host shows it: "[Cert] Packing: 45%".
void stageProgress(uint64_t runID, NSString *stage, uint64_t done, uint64_t total) {
    NSString *line = [@"[Cert] " stringByAppendingString:stage];
    if (!total) {
        progress(runID, line);
    } else if (o_progress) {
        NSLog(@"%@ %llu%%", line, done * 100 / total);
        const char *text = line.UTF8String;
        o_progress(runID, (uint64_t)text, strlen(text), done, total, 0);
    }
}

bool isCancelled(uint64_t runID) {
    std::lock_guard<std::mutex> lock(g_mutex);
    return g_runs[runID].cancelled;
}

/// Hands an error message back to Go as the run's result (Go frees it).
int32_t failRun(const CallArgs &a, NSString *message) {
    const char *utf8 = message.UTF8String;
    size_t n = strlen(utf8);
    char *buffer = (char *)malloc(n);
    memcpy(buffer, utf8, n);
    *(char **)a.outPtr = buffer;
    *(uint64_t *)a.outLenPtr = n;
    return 1;
}

struct EngineResult {
    int32_t rc;
    char *out;
    uint64_t outLen;
    std::string message() const { return out ? std::string(out, outLen) : std::string(); }
};

EngineResult callEngine(const Frame &request, uint64_t runID) {
    const std::string bytes = encodeFrame(request);
    EngineResult r = {0, nullptr, 0};
    r.rc = g_engine(kOpSideload, (uint64_t)bytes.data(), bytes.size(), (uint64_t)&r.out, (uint64_t)&r.outLen, runID);
    return r;
}

/// Releases a result we don't hand to Go. Must go through the engine: on success
/// it returns a non-heap pointer with length 0 that must not be free()d.
void releaseResult(const EngineResult &r) {
#ifdef SLCERT_TEST_DRY_INSTALL
    NSLog(@"[SLCert] TEST: releasing engine result rc=%d out=%p len=%llu", r.rc, r.out, r.outLen);
#endif
    uint64_t args[2] = {(uint64_t)r.out, r.outLen};
    g_disposeof(args);
}

int32_t passResult(const CallArgs &a, const EngineResult &r) {
    *(char **)a.outPtr = r.out;
    *(uint64_t *)a.outLenPtr = r.outLen;
    return r.rc;
}

NSString *makeWorkDir() {
    NSString *base = [NSTemporaryDirectory() stringByAppendingPathComponent:@"slcert-XXXXXX"];
    char *templ = strdup(base.fileSystemRepresentation);
    char *made = mkdtemp(templ);  // 0700
    NSString *dir = made ? [NSFileManager.defaultManager stringWithFileSystemRepresentation:made length:strlen(made)] : nil;
    free(templ);
    return dir;
}

NSString *chooseSaveLocation(NSString *suggestedName) {
    __block NSString *chosen = nil;
    dispatch_sync(dispatch_get_main_queue(), ^{
        NSSavePanel *panel = [NSSavePanel savePanel];
        panel.title = @"Where do we export the certificate-signed IPA?";
        panel.nameFieldStringValue = suggestedName;
        if ([panel runModal] == NSModalResponseOK) chosen = panel.URL.path;
    });
    return chosen;
}

/// zsign `input` into `finalPath`, replacing it only after a verified success.
bool signTo(uint64_t runID, SLCertProfile *profile, NSString *input, NSString *finalPath, NSString *workDir,
            NSString **errorText) {
    NSString *staged = [workDir stringByAppendingPathComponent:@"signed.ipa"];
    NSError *error = nil;
    BOOL ok = SLSignIPA(profile, SLCertStore.shared.bundleIDMode, input, staged,
                        ^(NSString *line) { progress(runID, line); },
                        ^(NSString *stage, uint64_t done, uint64_t total) { stageProgress(runID, stage, done, total); },
                        ^BOOL { return isCancelled(runID); }, &error);
    if (ok && ![finalPath isEqualToString:staged]) {
        NSFileManager *fm = NSFileManager.defaultManager;
        [fm removeItemAtPath:finalPath error:nil];
        ok = [fm moveItemAtPath:staged toPath:finalPath error:&error];
    }
    if (!ok && errorText) *errorText = error.localizedDescription ?: @"unknown signing error";
    return ok;
}

int32_t runExportWithCertificate(const CallArgs &a, const Frame &request, SLCertProfile *profile, NSString *work) {
    const uint64_t runID = a.runID;
    progress(runID, @"[Cert] Export mode: the exported IPA will be signed with your certificate");
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_runs[runID].watchExportPath = true;
    }
    EngineResult r = callEngine(request, runID);
    std::string chosen;
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        chosen = g_runs[runID].chosenExportPath;
    }
    NSString *input = nil, *target = nil;
    if (r.rc == 0 && !chosen.empty()) {
        target = [NSString stringWithUTF8String:chosen.c_str()];
        input = target;
    } else if (r.rc != 0 && r.message().rfind(kNothingToExport, 0) == 0) {
        input = [NSString stringWithUTF8String:request[kFieldIPA].c_str()];
        NSString *name = [input.lastPathComponent.stringByDeletingPathExtension stringByAppendingString:@" Signed.ipa"];
        target = chooseSaveLocation(name);
        if (!target) {
            releaseResult(r);
            return failRun(a, @"Export cancelled");
        }
    } else if (r.rc != 0) {
        return passResult(a, r);
    } else {
        releaseResult(r);
        return failRun(a, @"Certificate signing failed: the exported file could not be located, so it is NOT signed.");
    }
    releaseResult(r);
    if (isCancelled(runID)) return failRun(a, @"Cancelled");
    NSString *errorText = nil;
    if (!signTo(runID, profile, input, target, work, &errorText)) {
        NSString *warning = [input isEqualToString:target]  // the engine's unsigned export is still there
                                ? [NSString stringWithFormat:@" Do not use %@: it is NOT signed.", target]
                                : @"";
        return failRun(a, [NSString stringWithFormat:@"Certificate signing failed: %@.%@", errorText, warning]);
    }
    progress(runID, [NSString stringWithFormat:@"[Cert] Signed IPA saved to %@", target]);
    *(char **)a.outPtr = nullptr;
    *(uint64_t *)a.outLenPtr = 0;
    return 0;
}

int32_t runInstallWithCertificate(const CallArgs &a, const Frame &request, SLCertProfile *profile, NSString *work) {
    const uint64_t runID = a.runID;
    const NSString *exported = [work stringByAppendingPathComponent:@"prepared.ipa"];
    // As the 0.72 hook did: say early when the profile doesn't cover this device.
    NSString *udid = [[NSString stringWithUTF8String:request[kFieldUDID].c_str()] ?: @""
        stringByReplacingOccurrencesOfString:@"-wifi" withString:@""];
    if (udid.length && profile.devices.count && ![profile.devices containsObject:udid]) {
        progress(runID, [NSString stringWithFormat:@"[Cert] WARNING: device %@ is not in this provisioning profile; "
                                                    "iOS will likely reject the install", udid]);
    }

    // Phase 1: let the engine apply the Advanced Options, exporting unsigned.
    progress(runID, @"[Cert] Step 1/3: applying your options (unsigned export)");
    Frame exportRequest = request;
    exportRequest[kFieldSignMode] = u32Field(SLSignModeExport);
    exportRequest[kFieldUDID].clear();  // as Sideloadly's own Export mode does
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_runs[runID].autoExportPath = exported.UTF8String;
    }
    EngineResult prepared = callEngine(exportRequest, runID);
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_runs[runID].autoExportPath.clear();
    }
    NSString *input = nil;
    if (prepared.rc == 0 && [NSFileManager.defaultManager fileExistsAtPath:(NSString *)exported]) {
        input = (NSString *)exported;
    } else if (prepared.rc != 0 && prepared.message().rfind(kNothingToExport, 0) == 0) {
        progress(runID, @"[Cert] No modifications requested: signing the original IPA");
        input = [NSString stringWithUTF8String:request[kFieldIPA].c_str()];
    } else if (prepared.rc != 0) {
        return passResult(a, prepared);  // surface the engine's own error unchanged
    } else {
        releaseResult(prepared);
        return failRun(a, @"Certificate signing failed: Sideloadly did not produce the file to sign. Nothing was installed.");
    }
    releaseResult(prepared);
    if (isCancelled(runID)) return failRun(a, @"Cancelled");

    // Phase 2: sign with the certificate.
    progress(runID, @"[Cert] Step 2/3: signing with your certificate");
    NSString *signedPath = [work stringByAppendingPathComponent:@"certificate-signed.ipa"];
    NSString *errorText = nil;
    if (!signTo(runID, profile, input, signedPath, work, &errorText)) {
        if (isCancelled(runID)) return failRun(a, @"Cancelled");
        return failRun(a, [NSString stringWithFormat:@"Certificate signing failed: %@", errorText]);
    }
    if (isCancelled(runID)) return failRun(a, @"Cancelled");

    // Phase 3: install the signed IPA exactly as it is (no further edits).
    progress(runID, @"[Cert] Step 3/3: installing the signed app (Normal Install)");
    {
        // The host skips a stage it has already shown to 100% (phase 1 uses the same
        // names), so the install's progress bar would stand still. Rename them.
        std::lock_guard<std::mutex> lock(g_mutex);
        g_runs[runID].stagePrefix = "Install - ";
    }
    const Frame installRequest = installRequestFor(request, signedPath.UTF8String);
#ifdef SLCERT_TEST_DRY_INSTALL
    // Test builds only: keep the signed IPA and the request instead of touching a device.
    if (const char *outDir = getenv("SLCERT_TEST_OUT")) {
        NSString *dir = @(outDir);
        [NSFileManager.defaultManager copyItemAtPath:signedPath toPath:[dir stringByAppendingPathComponent:@"dry-install.ipa"] error:nil];
        const std::string bytes = encodeFrame(installRequest);
        [[NSData dataWithBytes:bytes.data() length:bytes.size()]
            writeToFile:[dir stringByAppendingPathComponent:@"dry-install.frame"] atomically:YES];
    }
    // Prove a second engine call in the same run works, on the signed IPA, without
    // touching a device: an Export of it with one harmless extra Info.plist key.
    if (const char *outDir = getenv("SLCERT_TEST_OUT")) {
        Frame second = installRequest;
        second[kFieldSignMode] = u32Field(SLSignModeExport);
        second[kFieldUDID].clear();
        second[kFieldInfoProps] = encodeFrame(Frame{"SLCertSecondPass", u32Field(1), "ok"});
        // Optionally give the second call its own run number, to see whether the engine keeps per-run state.
        const char *own = getenv("SLCERT_TEST_SECOND_OWN_RUN");
        const uint64_t secondRun = own && *own ? runID + 0x1000000 : runID;
        {
            std::lock_guard<std::mutex> lock(g_mutex);
            g_runs[secondRun].autoExportPath = std::string(outDir) + "/second-pass.ipa";
        }
        EngineResult r = callEngine(second, secondRun);
        NSLog(@"[SLCert] TEST: second engine call rc=%d message=\"%s\"", r.rc, r.message().c_str());
        releaseResult(r);
    }
    progress(runID, @"[Cert] DRY RUN: install skipped");
    *(char **)a.outPtr = nullptr;
    *(uint64_t *)a.outLenPtr = 0;
    return 0;
#else
    return passResult(a, callEngine(installRequest, runID));
#endif
}

void finishRun(const CallArgs &a, const int32_t *rc) {
#ifdef SLCERT_TEST_DRY_INSTALL
    // The GUI test waits for this: written once per finished sideload run.
    if (const char *outDir = getenv("SLCERT_TEST_OUT"); outDir && a.op == kOpSideload) {
        NSString *text = rc ? [NSString stringWithFormat:@"rc=%d\n", *rc] : @"rc=passed-through\n";
        if (rc && *rc != 0 && *(char **)a.outPtr) {
            NSString *message = [[NSString alloc] initWithBytes:*(char **)a.outPtr
                                                         length:*(uint64_t *)a.outLenPtr
                                                       encoding:NSUTF8StringEncoding];
            text = [text stringByAppendingString:message ?: @""];
        }
        [text writeToFile:[@(outDir) stringByAppendingPathComponent:@"run-finished.txt"]
               atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
#endif
    std::lock_guard<std::mutex> lock(g_mutex);
    g_runs.erase(a.runID);
}

void hookDispatchRun(void *v) {
    const CallArgs a = *static_cast<CallArgs *>(v);
    Frame request;
    SLCertProfile *profile = nil;
    NSString *refusal = nil;
    uint32_t mode = UINT32_MAX;
    if (a.op == kOpSideload) {
        const bool known = decodeFrame((const uint8_t *)a.in, a.inLen, request) && request.size() == kRequestFields &&
                           request[kFieldSignMode].size() == 4 && request[kFieldFlags].size() == 4;
        if (known) mode = u32Value(request[kFieldSignMode]);
#ifdef SLCERT_TEST_DRY_INSTALL
        for (size_t i = 0; i < request.size(); i++) {
            if (request[i].find(kMacInstallFolder) != std::string::npos) {
                NSLog(@"[SLCert] TEST: request field %zu holds the Mac-install folder (mode %u)", i, mode);
                // With no iPhone attached, the test may treat the Mac as a device by
                // dropping that folder. The install step is skipped either way.
                if (getenv("SLCERT_TEST_MAC_AS_DEVICE")) request[i].clear();
            }
        }
#endif
        @autoreleasepool {
            // What the panel promises: ticked, with a certificate that unlocked.
            const BOOL inEffect = SLCertStore.shared.signingEnabled && SLCertStore.shared.statusState == SLBannerActive;
            if (inEffect && (!known || mode == SLSignModeNormalInstall || mode == SLSignModeExport)) {
                if (!known) {
                    refusal = @"Certificate signing does not support this Sideloadly version.";
                } else if (isMacInstall(request)) {
                    refusal = @"Select your iPhone or iPad (not this Mac). Certificate signing can't install to a Mac.";
                } else if (!(profile = SLCertStore.shared.activeProfile)) {
                    refusal = @"Certificate files not found.";
                }
            }
        }
    }
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_runs[a.runID] = RunState();
    }
    if (refusal) {
        // Same stack adjustment as below: progress() calls back into Go.
        char *top = g_topOfStack();
        int32_t rc;
        @autoreleasepool {
            NSString *message = [refusal stringByAppendingString:@" Nothing was installed "
                                                                  "(untick the certificate box to continue without it)."];
            progress(a.runID, [@"[Cert] " stringByAppendingString:message]);
            rc = failRun(a, message);
        }
        static_cast<CallArgs *>((void *)((char *)v + (g_topOfStack() - top)))->ret = rc;
        finishRun(a, &rc);
        return;
    }
#ifdef SLCERT_TEST_DRY_INSTALL
    // Test builds can never reach a device: only certificate runs (whose install
    // step is skipped) and plain exports are allowed through.
    if (!profile && mode != SLSignModeExport) {
        NSLog(@"[SLCert] TEST BUILD: refusing a non-certificate run (mode %u)", mode);
        CallArgs refused = a;
        failRun(refused, @"Test build: refusing to run a non-certificate install");
        static_cast<CallArgs *>(v)->ret = 1;
        const int32_t one = 1;
        finishRun(a, &one);
        return;
    }
#endif
    int32_t rc = 0;
    const bool passThrough = !profile;
    if (passThrough) {
        o_dispatchRun(v);  // untouched pass-through (the original wrapper adjusts the stack itself)
    } else {
        // Same stack adjustment as the original wrapper: Go may move this
        // goroutine's stack while the engine calls back into Go.
        char *top = g_topOfStack();
        @autoreleasepool {
            // Signing a large app takes a while: keep macOS from napping the app
            // (and slowing it down) while it runs in the background.
            id<NSObject> activity = [NSProcessInfo.processInfo beginActivityWithOptions:NSActivityUserInitiated
                                                                                 reason:@"Certificate signing"];
            NSString *work = makeWorkDir();
            if (!work) {
                rc = failRun(a, @"Certificate signing failed: cannot create a work folder");
            } else {
                rc = mode == SLSignModeExport ? runExportWithCertificate(a, request, profile, work)
                                              : runInstallWithCertificate(a, request, profile, work);
                [NSFileManager.defaultManager removeItemAtPath:work error:nil];
            }
            [NSProcessInfo.processInfo endActivity:activity];
        }
        static_cast<CallArgs *>((void *)((char *)v + (g_topOfStack() - top)))->ret = rc;
    }
    finishRun(a, passThrough ? nullptr : &rc);  // a pass-through result went straight to Go
}

void hookStopRun(void *v) {
    const uint64_t runID = *static_cast<uint64_t *>(v);
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        auto it = g_runs.find(runID);
        if (it != g_runs.end()) it->second.cancelled = true;
    }
    o_stopRun(v);
}

void hookReplyTo(void *v) {
    const uint64_t *args = static_cast<uint64_t *>(v);
    Frame reply;
    if (decodeFrame((const uint8_t *)args[1], args[2], reply) && reply.size() == 2 && reply[0] == u32Field(1)) {
        std::lock_guard<std::mutex> lock(g_mutex);
        for (auto &entry : g_runs) {
            if (entry.second.pendingHandle == args[0]) {
                entry.second.chosenExportPath = reply[1];
                entry.second.pendingHandle = 0;
            }
        }
    }
    o_replyTo(v);
}

uint64_t askCallback(uint64_t runID, uint64_t kind, uint64_t data, uint64_t len, uint64_t handle, uint64_t extra) {
    if ((kind & 0xffffffff) == kAskExportPath) {
        std::string autoPath;
        {
            std::lock_guard<std::mutex> lock(g_mutex);
            auto it = g_runs.find(runID);
            if (it != g_runs.end()) {
                autoPath = it->second.autoExportPath;
                if (autoPath.empty() && it->second.watchExportPath) it->second.pendingHandle = handle;
            }
        }
        if (!autoPath.empty()) {
            replyToEngine(handle, encodeFrame(Frame{u32Field(1), autoPath}));
            return 1;
        }
    }
    return o_ask(runID, kind, data, len, handle, extra);
}

/// The engine's own progress, with the final install's stages renamed.
uint64_t progressCallback(uint64_t runID, uint64_t text, uint64_t len, uint64_t cur, uint64_t total, uint64_t extra) {
    std::string renamed;
    if (total && text) {
        std::lock_guard<std::mutex> lock(g_mutex);
        auto it = g_runs.find(runID);
        if (it != g_runs.end() && !it->second.stagePrefix.empty()) {
            renamed = it->second.stagePrefix + std::string((const char *)text, len);
        }
    }
    if (renamed.empty()) return o_progress(runID, text, len, cur, total, extra);
    return o_progress(runID, (uint64_t)renamed.data(), renamed.size(), cur, total, extra);
}

void hookRegisterRun(void *v) {
    o_registerRun(v);
    NSDictionary *progressInfo = g_off[@"callbacks"][@"progress"];
    NSDictionary *askInfo = g_off[@"callbacks"][@"ask"];
    uint64_t *progressSlot = (uint64_t *)runtimeAddr(progressInfo[@"slot"]);
    uint64_t *askSlot = (uint64_t *)runtimeAddr(askInfo[@"slot"]);
    if (*progressSlot == runtimeAddr(progressInfo[@"target"])) {
        o_progress = (Callback)*progressSlot;
        *progressSlot = (uint64_t)&progressCallback;
    }
    if (*askSlot == runtimeAddr(askInfo[@"target"])) {
        o_ask = (Callback)*askSlot;
        *askSlot = (uint64_t)&askCallback;
    }
    if (!o_ask || !o_progress) NSLog(@"[SLCert] engine callbacks not recognised");
}

bool inMainText(uint64_t address) {
    const struct mach_header_64 *header = (const struct mach_header_64 *)_dyld_get_image_header(0);
    const uint8_t *cursor = (const uint8_t *)(header + 1);
    for (uint32_t i = 0; i < header->ncmds; i++) {
        const struct load_command *cmd = (const struct load_command *)cursor;
        if (cmd->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)cursor;
            if (strcmp(seg->segname, "__TEXT") == 0) {
                const uint64_t start = seg->vmaddr + g_slide;
                return address >= start && address < start + seg->vmsize;
            }
        }
        cursor += cmd->cmdsize;
    }
    return false;
}

}  // namespace

BOOL SLEngineInstall(NSDictionary *offsets, NSString **why) {
    auto refuse = [&](NSString *reason) {
        if (why) *why = reason;
        return NO;
    };
    if (![offsets[@"slots"] isKindOfClass:NSDictionary.class]) return refuse(@"offsets file missing or invalid");
    g_off = offsets;
    g_slide = _dyld_get_image_vmaddr_slide(0);

    const uint64_t anchor = runtimeAddr(offsets[@"anchor"]);
    const uint64_t engine = runtimeAddr(offsets[@"engine"]);
    const uint64_t topOfStack = runtimeAddr(offsets[@"topofstack"]);
    if (!inMainText(anchor) || !inMainText(engine) || !inMainText(topOfStack)) return refuse(@"code addresses out of range");

    struct Hook {
        const char *name;
        void *replacement;
        Wrapper *original;
    } hooks[] = {
        {"dispatchRun", (void *)&hookDispatchRun, &o_dispatchRun},
        {"registerRun", (void *)&hookRegisterRun, &o_registerRun},
        {"replyTo", (void *)&hookReplyTo, &o_replyTo},
        {"stopRun", (void *)&hookStopRun, &o_stopRun},
    };
    // Verify every slot before changing any of them.
    for (const Hook &h : hooks) {
        NSDictionary *info = offsets[@"slots"][@(h.name)];
        uint64_t *slot = (uint64_t *)runtimeAddr(info[@"slot"]);
        if (!info || *slot != runtimeAddr(info[@"target"])) {
            return refuse([NSString stringWithFormat:@"engine slot %s does not match this build", h.name]);
        }
    }
    NSDictionary *dispose = offsets[@"slots"][@"disposeof"];
    uint64_t *disposeSlot = (uint64_t *)runtimeAddr(dispose[@"slot"]);
    if (!dispose || *disposeSlot != runtimeAddr(dispose[@"target"])) {
        return refuse(@"engine slot disposeof does not match this build");
    }
    g_disposeof = (Wrapper)*disposeSlot;
    for (const Hook &h : hooks) {
        uint64_t *slot = (uint64_t *)runtimeAddr(offsets[@"slots"][@(h.name)][@"slot"]);
        *h.original = (Wrapper)*slot;
        *slot = (uint64_t)h.replacement;
    }
    g_engine = (EngineFn)engine;
    g_topOfStack = (TopOfStackFn)topOfStack;
    g_signMode = (int64_t *)runtimeAddr(offsets[@"sign_mode"]);
    g_ready = true;
    return YES;
}

BOOL SLEngineReady(void) { return g_ready; }

SLSignMode SLGetSignMode(void) { return g_ready ? (SLSignMode)*g_signMode : SLSignModeAppleID; }

void SLSetSignMode(SLSignMode mode) {
    if (g_ready && mode >= SLSignModeNormalInstall && mode <= SLSignModeAppleID) *g_signMode = mode;
}
