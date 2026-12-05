// slcert_engine.h — hooks on Sideloadly 0.80's native signing engine.
#pragma once
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Values of the app's "Signing Mode" setting (reset to Apple ID on every launch).
typedef NS_ENUM(int64_t, SLSignMode) {
    SLSignModeNormalInstall = 0,
    SLSignModeExport = 1,
    SLSignModeAdHoc = 2,
    SLSignModeAppleID = 3,
};

/// Verifies every offset against the running binary and installs the hooks.
/// Returns NO (and changes nothing) if anything does not match.
BOOL SLEngineInstall(NSDictionary *offsets, NSString *_Nullable *_Nullable why);
BOOL SLEngineReady(void);
SLSignMode SLGetSignMode(void);
void SLSetSignMode(SLSignMode mode);

NS_ASSUME_NONNULL_END
