// slcert_cert.h — certificate profiles, password resolution and zsign signing.
//
// Native port of the 0.72 Python hook (`sideloadly_cert_hook.py`). It reads and
// writes the same ~/.sideloadly-cert/config.json, so an existing certificate
// setup carries over unchanged.
//
// Security invariant: certificate passwords are never logged or written to the
// UI-state; openssl receives them through the environment, not argv.
#pragma once
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface SLCertProfile : NSObject
@property(copy) NSString *p12Path;
@property(copy) NSString *provPath;
@property(copy, nullable) NSString *passwordFile;
@property(copy, nullable) NSString *inlinePassword;
@property(copy) NSString *teamName;
@property(copy) NSString *teamID;
@property(copy) NSString *profileName;
@property(copy) NSString *uuid;
@property(copy) NSString *appIDFull;
@property(copy) NSString *profileBundleID;
@property(copy) NSArray<NSString *> *devices;
@property(strong, nullable) NSDate *expiration;
@property(readonly) NSInteger daysRemaining;
@property(readonly) NSString *label;
+ (nullable instancetype)profileWithP12:(NSString *)p12
                              provision:(NSString *)prov
                           passwordFile:(nullable NSString *)passwordFile
                               password:(nullable NSString *)password
                                  error:(NSError **)error;
/// The first candidate that unlocks the .p12 (never logged).
- (nullable NSString *)resolvePassword:(NSError **)error;
- (NSString *)statusLine;
- (NSString *)describe;
@end

typedef NS_ENUM(NSInteger, SLBannerState) {
    SLBannerIdle,
    SLBannerStaged,
    SLBannerNeedPassword,
    SLBannerActive,
    SLBannerError,
};

/// Process-wide certificate configuration (config.json + the panel's staging state).
@interface SLCertStore : NSObject
+ (instancetype)shared;
@property(readonly) NSString *stagedP12;
@property(readonly) NSString *stagedProv;
@property(readonly) NSString *statusText;
@property(readonly) SLBannerState statusState;
@property(nonatomic) BOOL signingEnabled;
@property(nonatomic, copy) NSString *bundleIDMode;  // keep_original | match_profile
- (nullable SLCertProfile *)activeProfile;
- (NSArray<SLCertProfile *> *)allProfiles;
- (void)stagePaths:(NSArray<NSString *> *)paths password:(nullable NSString *)password;
- (void)applyP12:(NSString *)p12 provision:(NSString *)prov password:(nullable NSString *)password;
- (void)clear;
- (void)refreshStatus;
@end

/// How far one signing stage is; total 0 means the stage has no measurable end.
typedef void (^SLStageProgress)(NSString *stage, uint64_t done, uint64_t total);

/// Signs `input` with `profile` via zsign and checks the result.
/// `log` receives secret-free lines, `progress` the stage percentages, and
/// `cancelled` is polled while zsign runs: YES stops it at once.
BOOL SLSignIPA(SLCertProfile *profile, NSString *bundleIDMode, NSString *input, NSString *output,
               void (^log)(NSString *line), SLStageProgress _Nullable progress, BOOL (^_Nullable cancelled)(void),
               NSError **error);

NSString *_Nullable SLFindZsign(void);

NS_ASSUME_NONNULL_END
