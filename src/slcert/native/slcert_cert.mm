// slcert_cert.mm — see slcert_cert.h.
#import "slcert_cert.h"
#import <Security/Security.h>
#include <fts.h>
#include <sys/stat.h>
#include <sys/sysctl.h>

static NSString *const kUploadFolderName = @"Desktop/apple dev certificate";
static const unichar kNBSP = 0x00A0;

static NSError *SLError(NSString *message) {
    return [NSError errorWithDomain:@"SLCert" code:1 userInfo:@{NSLocalizedDescriptionKey : message}];
}

/// Runs a tool without a shell. Returns the exit status; stdout+stderr go to `output`.
static int SLRun(NSString *tool, NSArray<NSString *> *args, NSDictionary<NSString *, NSString *> *extraEnv,
                 NSString *__autoreleasing *output) {
    NSTask *task = [NSTask new];
    task.executableURL = [NSURL fileURLWithPath:tool];
    task.arguments = args;
    if (extraEnv.count) {
        NSMutableDictionary *env = [NSProcessInfo.processInfo.environment mutableCopy];
        [env addEntriesFromDictionary:extraEnv];
        task.environment = env;
    }
    NSPipe *pipe = [NSPipe pipe];
    task.standardOutput = pipe;
    task.standardError = pipe;
    task.standardInput = [NSFileHandle fileHandleWithNullDevice];
    NSError *launchError = nil;
    if (![task launchAndReturnError:&launchError]) {
        if (output) *output = launchError.localizedDescription;
        return -1;
    }
    NSData *data = [pipe.fileHandleForReading readDataToEndOfFile];
    [task waitUntilExit];
    if (output) *output = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @"";
    return task.terminationStatus;
}

static BOOL SLIsFile(NSString *path) {
    BOOL dir = NO;
    return path.length && [NSFileManager.defaultManager fileExistsAtPath:path isDirectory:&dir] && !dir;
}

static BOOL SLIsDir(NSString *path) {
    BOOL dir = NO;
    return path.length && [NSFileManager.defaultManager fileExistsAtPath:path isDirectory:&dir] && dir;
}

static NSString *SLAbs(NSString *path) {
    return [path.stringByExpandingTildeInPath stringByStandardizingPath];
}

static NSArray<NSString *> *SLFilesWithExtensions(NSString *folder, NSArray<NSString *> *exts) {
    NSMutableArray *out = [NSMutableArray array];
    for (NSString *ext in exts) {
        NSMutableArray *group = [NSMutableArray array];
        for (NSString *name in [NSFileManager.defaultManager contentsOfDirectoryAtPath:folder error:nil]) {
            if ([name.pathExtension caseInsensitiveCompare:ext] == NSOrderedSame) {
                [group addObject:[folder stringByAppendingPathComponent:name]];
            }
        }
        [out addObjectsFromArray:[group sortedArrayUsingSelector:@selector(compare:)]];
    }
    return out;
}

static NSString *SLSiblingPasswordFile(NSString *p12) {
    NSString *folder = p12.stringByDeletingLastPathComponent;
    NSString *stemTxt = [p12.lastPathComponent.stringByDeletingPathExtension stringByAppendingString:@".txt"];
    for (NSString *name in @[ @"PASSWORD.txt", @"password.txt", stemTxt, @"pass.txt" ]) {
        NSString *candidate = [folder stringByAppendingPathComponent:name];
        if (SLIsFile(candidate)) return candidate;
    }
    return nil;
}

/// Same candidate order as the 0.72 hook: explicit "password: X" patterns,
/// then plain lines, then single tokens, then the empty password.
static NSArray<NSString *> *SLPasswordCandidates(NSString *file) {
    NSString *text = file ? [NSString stringWithContentsOfFile:file encoding:NSUTF8StringEncoding error:nil] : nil;
    NSMutableOrderedSet<NSString *> *out = [NSMutableOrderedSet orderedSet];
    if (!text) return @[ @"" ];
    NSCharacterSet *ws = NSCharacterSet.whitespaceAndNewlineCharacterSet;
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    for (NSString *raw in [text componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
        NSString *line = [raw stringByTrimmingCharactersInSet:ws];
        if (line.length) [lines addObject:line];
    }
    NSRegularExpression *re = [NSRegularExpression
        regularExpressionWithPattern:@"(?:password\\s*(?:is)?\\s*[:=-]\\s*)([^\\s]+)"
                             options:NSRegularExpressionCaseInsensitive
                               error:nil];
    for (NSString *line in lines) {
        NSTextCheckingResult *m = [re firstMatchInString:line options:0 range:NSMakeRange(0, line.length)];
        if (m) [out addObject:[line substringWithRange:[m rangeAtIndex:1]]];
    }
    NSCharacterSet *decor = [NSCharacterSet characterSetWithCharactersInString:@"=-*#_ "];
    for (NSString *line in lines) {
        if ([line stringByTrimmingCharactersInSet:decor].length == 0) continue;
        NSString *lower = line.lowercaseString;
        if ([lower containsString:@"http://"] || [lower containsString:@"https://"] || [lower containsString:@"telegram"]) continue;
        NSRange colon = [line rangeOfString:@":"];
        if ([lower containsString:@"password"] && colon.location != NSNotFound) {
            NSString *after = [[line substringFromIndex:colon.location + 1] stringByTrimmingCharactersInSet:ws];
            if (after.length) [out addObject:after];
            continue;
        }
        [out addObject:line];
    }
    for (NSString *line in lines) {
        for (NSString *token in [line componentsSeparatedByCharactersInSet:ws]) {
            if (token.length && token.length <= 64) [out addObject:token];
        }
    }
    [out addObject:@""];
    return out.array;
}

/// Import into process memory only: nothing touches the keychain and the
/// password never leaves this process.
static OSStatus SLImportInMemory(NSData *p12, NSString *password) API_AVAILABLE(macos(15.0)) {
    NSDictionary *options = @{
        (__bridge NSString *)kSecImportExportPassphrase : password,
        (__bridge NSString *)kSecImportToMemoryOnly : @YES,
    };
    CFArrayRef items = NULL;
    const OSStatus status = SecPKCS12Import((__bridge CFDataRef)p12, (__bridge CFDictionaryRef)options, &items);
    NSArray *imported = CFBridgingRelease(items);
    if (status != errSecSuccess) return status;
    for (NSDictionary *item in imported) {
        if (item[(__bridge NSString *)kSecImportItemIdentity]) return errSecSuccess;
    }
    return errSecItemNotFound;
}

/// macOS 14 and older. This app runs as x86_64, and the x86_64 slice of
/// /usr/bin/openssl segfaults on some .p12 files, so use the native slice.
static BOOL SLUnlocksWithOpenSSL(NSString *p12, NSString *password) {
    int appleSilicon = 0;
    size_t size = sizeof(appleSilicon);
    sysctlbyname("hw.optional.arm64", &appleSilicon, &size, NULL, 0);
    NSMutableArray *args = [@[ @"pkcs12", @"-in", p12, @"-nokeys", @"-clcerts", @"-passin", @"env:SLCERT_P12_PASS" ] mutableCopy];
    NSString *tool = @"/usr/bin/openssl";
    if (appleSilicon) {
        [args insertObjects:@[ @"-arm64", tool ] atIndexes:[NSIndexSet indexSetWithIndexesInRange:NSMakeRange(0, 2)]];
        tool = @"/usr/bin/arch";
    }
    NSString *out = nil;
    int rc = SLRun(tool, args, @{@"SLCERT_P12_PASS" : password}, &out);
    return rc == 0 && [out containsString:@"BEGIN CERTIFICATE"];
}

static BOOL SLUnlocks(NSString *p12, NSString *password) {
    if (@available(macOS 15.0, *)) {
        NSData *data = [NSData dataWithContentsOfFile:p12];
        if (!data) return NO;
        const OSStatus status = SLImportInMemory(data, password);
        if (status == errSecSuccess) return YES;
        // errSecDecode: the password passed, but Security cannot decrypt this
        // file's older encryption. Anything else means wrong password.
        if (status != errSecDecode) return NO;
    }
    return SLUnlocksWithOpenSSL(p12, password);
}

static NSDictionary *SLParseProvision(NSString *path, NSError **error) {
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (!data) {
        if (error) *error = SLError(@"Cannot read the provisioning profile");
        return nil;
    }
    NSData *startTag = [@"<?xml" dataUsingEncoding:NSASCIIStringEncoding];
    NSData *endTag = [@"</plist>" dataUsingEncoding:NSASCIIStringEncoding];
    NSRange s = [data rangeOfData:startTag options:0 range:NSMakeRange(0, data.length)];
    if (s.location != NSNotFound) {
        NSRange e = [data rangeOfData:endTag options:0 range:NSMakeRange(s.location, data.length - s.location)];
        if (e.location != NSNotFound) {
            NSData *xml = [data subdataWithRange:NSMakeRange(s.location, NSMaxRange(e) - s.location)];
            id plist = [NSPropertyListSerialization propertyListWithData:xml options:0 format:nil error:nil];
            if ([plist isKindOfClass:NSDictionary.class]) return plist;
        }
    }
    if (error) *error = SLError(@"Not a valid .mobileprovision file");
    return nil;
}

@implementation SLCertProfile

+ (instancetype)profileWithP12:(NSString *)p12 provision:(NSString *)prov passwordFile:(NSString *)passwordFile
                      password:(NSString *)password error:(NSError **)error {
    if (!SLIsFile(p12) || !SLIsFile(prov)) {
        if (error) *error = SLError(@".p12 or .mobileprovision file not found");
        return nil;
    }
    NSDictionary *plist = SLParseProvision(prov, error);
    if (!plist) return nil;
    SLCertProfile *p = [SLCertProfile new];
    p.p12Path = SLAbs(p12);
    p.provPath = SLAbs(prov);
    p.passwordFile = passwordFile.length ? SLAbs(passwordFile) : nil;
    p.inlinePassword = password;
    NSArray *teams = [plist[@"TeamIdentifier"] isKindOfClass:NSArray.class] ? plist[@"TeamIdentifier"] : @[];
    p.teamName = [plist[@"TeamName"] description] ?: @"Unknown Team";
    p.teamID = teams.count ? [teams[0] description] : @"UNKNOWN";
    p.profileName = [plist[@"Name"] description] ?: prov.lastPathComponent;
    p.uuid = [plist[@"UUID"] description] ?: @"";
    p.devices = [plist[@"ProvisionedDevices"] isKindOfClass:NSArray.class] ? plist[@"ProvisionedDevices"] : @[];
    p.expiration = [plist[@"ExpirationDate"] isKindOfClass:NSDate.class] ? plist[@"ExpirationDate"] : nil;
    NSDictionary *ent = [plist[@"Entitlements"] isKindOfClass:NSDictionary.class] ? plist[@"Entitlements"] : @{};
    p.appIDFull = [ent[@"application-identifier"] description] ?: @"";
    NSRange dot = [p.appIDFull rangeOfString:@"."];
    p.profileBundleID = dot.location != NSNotFound ? [p.appIDFull substringFromIndex:dot.location + 1] : p.appIDFull;
    return p;
}

- (NSInteger)daysRemaining {
    if (!self.expiration) return 0;
    return MAX(0, (NSInteger)(self.expiration.timeIntervalSinceNow / 86400.0));
}

/// Same label as the 0.72 hook (non-breaking spaces), so `active_profile` still matches.
- (NSString *)label {
    NSString *raw = [NSString stringWithFormat:@"[Cert]%C%@ (%@) — %@", kNBSP, self.teamName, self.teamID,
                                               self.p12Path.lastPathComponent];
    return [raw stringByReplacingOccurrencesOfString:@" " withString:[NSString stringWithCharacters:&kNBSP length:1]];
}

- (NSString *)resolvePassword:(NSError **)error {
    NSMutableOrderedSet<NSString *> *candidates = [NSMutableOrderedSet orderedSet];
    if (self.inlinePassword) [candidates addObject:self.inlinePassword];
    if (self.passwordFile) [candidates addObjectsFromArray:SLPasswordCandidates(self.passwordFile)];
    [candidates addObject:@""];
    for (NSString *candidate in candidates) {
        if (SLUnlocks(self.p12Path, candidate)) return candidate;
    }
    if (error) *error = SLError(@"Could not unlock the .p12 (check the password)");
    return nil;
}

- (NSString *)expiryString {
    if (!self.expiration) return @"Unknown";
    NSDateFormatter *f = [NSDateFormatter new];
    f.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    f.timeZone = [NSTimeZone timeZoneWithAbbreviation:@"UTC"];
    f.dateFormat = @"yyyy-MM-dd";
    return [f stringFromDate:self.expiration];
}

- (NSString *)statusLine {
    return [NSString stringWithFormat:@"✓ Active: %@ (%@) | Expires: %@ (%ldd) | UDIDs: %lu", self.teamName,
                                      self.teamID, self.expiryString, (long)self.daysRemaining,
                                      (unsigned long)self.devices.count];
}

- (NSString *)describe {
    return [NSString stringWithFormat:@"%@ (%@)\n  P12: %@\n  Profile: %@\n  App ID: %@\n  UDIDs: %@\n  Expires: %@ (%ld days left)",
                     self.teamName, self.teamID, self.p12Path, self.profileName, self.appIDFull,
                     self.devices.count ? [self.devices componentsJoinedByString:@", "] : @"Wildcard/Enterprise",
                     self.expiryString, (long)self.daysRemaining];
}

@end

static SLCertProfile *SLDiscoverFolder(NSString *folder) {
    if (!SLIsDir(folder)) return nil;
    NSArray *p12s = SLFilesWithExtensions(folder, @[ @"p12", @"pfx" ]);
    NSArray *provs = SLFilesWithExtensions(folder, @[ @"mobileprovision", @"provisionprofile" ]);
    if (!p12s.count || !provs.count) return nil;
    NSString *p12 = p12s[0];
    NSString *prov = provs[0];
    NSString *stem = p12.lastPathComponent.stringByDeletingPathExtension;
    for (NSString *candidate in provs) {
        if ([candidate.lastPathComponent.stringByDeletingPathExtension caseInsensitiveCompare:stem] == NSOrderedSame) {
            prov = candidate;
            break;
        }
    }
    return [SLCertProfile profileWithP12:p12 provision:prov passwordFile:SLSiblingPasswordFile(p12) password:nil error:nil];
}

@interface SLCertStore ()
@property(readwrite, copy) NSString *stagedP12;
@property(readwrite, copy) NSString *stagedProv;
@property(copy) NSString *stagedPasswordFile;
@property(copy) NSString *stagedPassword;
@property(readwrite, copy) NSString *statusText;
@property(readwrite) SLBannerState statusState;
@end

@implementation SLCertStore

+ (instancetype)shared {
    static SLCertStore *store;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        store = [SLCertStore new];
        store.stagedP12 = store.stagedProv = store.stagedPasswordFile = store.stagedPassword = @"";
        store.statusText = @"";
        store.statusState = SLBannerIdle;
    });
    return store;
}

- (NSString *)configDir {
    return [NSHomeDirectory() stringByAppendingPathComponent:@".sideloadly-cert"];
}

- (NSString *)configPath {
    return [self.configDir stringByAppendingPathComponent:@"config.json"];
}

- (NSString *)defaultCertFolder {
    return [NSHomeDirectory() stringByAppendingPathComponent:kUploadFolderName];
}

- (NSMutableDictionary *)loadConfig {
    NSMutableDictionary *cfg = [@{
        @"active_profile" : NSNull.null,
        @"bundle_id_mode" : @"keep_original",
        @"profiles" : @[],
        @"search_dirs" : @[ self.defaultCertFolder ],
    } mutableCopy];
    NSData *data = [NSData dataWithContentsOfFile:self.configPath];
    id loaded = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    if ([loaded isKindOfClass:NSDictionary.class]) [cfg addEntriesFromDictionary:loaded];
    return cfg;
}

- (void)saveConfig:(NSDictionary *)cfg {
    NSFileManager *fm = NSFileManager.defaultManager;
    [fm createDirectoryAtPath:self.configDir withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions : @0700} error:nil];
    [fm setAttributes:@{NSFilePosixPermissions : @0700} ofItemAtPath:self.configDir error:nil];
    NSData *data = [NSJSONSerialization dataWithJSONObject:cfg
                                                   options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys
                                                     error:nil];
    if (data && [data writeToFile:self.configPath options:NSDataWritingAtomic error:nil]) {
        [fm setAttributes:@{NSFilePosixPermissions : @0600} ofItemAtPath:self.configPath error:nil];
    }
}

- (BOOL)signingEnabled {
    id value = self.loadConfig[@"signing_enabled"];
    return value ? [value boolValue] : YES;  // 0.72 preselected the certificate when one existed
}

- (void)setSigningEnabled:(BOOL)enabled {
    NSMutableDictionary *cfg = self.loadConfig;
    cfg[@"signing_enabled"] = @(enabled);
    [self saveConfig:cfg];
}

- (NSString *)bundleIDMode {
    NSString *mode = self.loadConfig[@"bundle_id_mode"];
    return [mode isEqual:@"match_profile"] ? @"match_profile" : @"keep_original";
}

- (void)setBundleIDMode:(NSString *)mode {
    NSMutableDictionary *cfg = self.loadConfig;
    cfg[@"bundle_id_mode"] = mode;
    [self saveConfig:cfg];
}

- (NSArray<SLCertProfile *> *)allProfiles {
    NSDictionary *cfg = self.loadConfig;
    NSMutableArray<SLCertProfile *> *out = [NSMutableArray array];
    NSMutableSet<NSString *> *labels = [NSMutableSet set];
    for (NSDictionary *entry in cfg[@"profiles"]) {
        if (![entry isKindOfClass:NSDictionary.class]) continue;
        NSString *pwFile = [entry[@"password_file"] isKindOfClass:NSString.class] ? entry[@"password_file"] : nil;
        NSString *password = [entry[@"password"] isKindOfClass:NSString.class] ? entry[@"password"] : nil;
        SLCertProfile *p = [SLCertProfile profileWithP12:[entry[@"p12_path"] description] ?: @""
                                               provision:[entry[@"prov_path"] description] ?: @""
                                            passwordFile:pwFile
                                                password:password
                                                   error:nil];
        if (p && ![labels containsObject:p.label]) {
            [labels addObject:p.label];
            [out addObject:p];
        }
    }
    NSMutableArray *dirs = [([cfg[@"search_dirs"] isKindOfClass:NSArray.class] ? cfg[@"search_dirs"] : @[]) mutableCopy];
    if (![cfg[@"ignore_default_folder"] boolValue] && ![dirs containsObject:self.defaultCertFolder]) {
        [dirs insertObject:self.defaultCertFolder atIndex:0];
    }
    for (NSString *dir in dirs) {
        SLCertProfile *p = SLDiscoverFolder(SLAbs([dir description]));
        if (p && ![labels containsObject:p.label]) {
            [labels addObject:p.label];
            [out addObject:p];
        }
    }
    return out;
}

- (SLCertProfile *)activeProfile {
    NSArray<SLCertProfile *> *profiles = self.allProfiles;
    if (!profiles.count) return nil;
    id pref = self.loadConfig[@"active_profile"];
    if ([pref isKindOfClass:NSString.class]) {
        NSString *nbsp = [NSString stringWithCharacters:&kNBSP length:1];
        NSString *wanted = [pref stringByReplacingOccurrencesOfString:@" " withString:nbsp];
        for (SLCertProfile *p in profiles) {
            if ([p.label isEqualToString:wanted]) return p;
        }
    }
    return profiles[0];
}

- (void)setBanner:(NSString *)text state:(SLBannerState)state {
    self.statusText = text;
    self.statusState = state;
}

- (void)refreshStatus {
    if (self.statusText.length && self.statusState != SLBannerIdle) return;
    SLCertProfile *p = self.activeProfile;
    if (p) {
        self.stagedP12 = p.p12Path;
        self.stagedProv = p.provPath;
        self.stagedPasswordFile = p.passwordFile ?: @"";
        // Only claim "Active" once the password really unlocks the .p12.
        if ([p resolvePassword:nil]) {
            [self setBanner:p.statusLine state:SLBannerActive];
        } else {
            [self setBanner:[NSString stringWithFormat:@"🔑 %@ found, but it needs its password. Enter it below and click Apply / Verify.",
                                                       p.p12Path.lastPathComponent]
                      state:SLBannerNeedPassword];
        }
    } else if (!self.statusText.length) {
        [self setBanner:@"Drag & drop .p12 and .mobileprovision here, or click Upload below." state:SLBannerIdle];
    }
}

- (BOOL)registerProfileWithPassword:(NSString *)password passwordFile:(NSString *)pwFile error:(NSError **)error {
    SLCertProfile *p = [SLCertProfile profileWithP12:self.stagedP12 provision:self.stagedProv passwordFile:pwFile
                                            password:password error:error];
    if (!p || ![p resolvePassword:error]) return NO;
    NSMutableDictionary *cfg = self.loadConfig;
    NSMutableDictionary *entry = [@{
        @"name" : p.p12Path.lastPathComponent.stringByDeletingPathExtension,
        @"p12_path" : p.p12Path,
        @"prov_path" : p.provPath,
        @"password_file" : p.passwordFile ?: (id)NSNull.null,
        @"bundle_id_mode" : self.bundleIDMode,
    } mutableCopy];
    if (password.length && !p.passwordFile) entry[@"password"] = password;  // config.json is 0600
    NSMutableArray *profiles = [NSMutableArray arrayWithObject:entry];
    for (NSDictionary *old in cfg[@"profiles"]) {
        if (![old[@"p12_path"] isEqual:p.p12Path] || ![old[@"prov_path"] isEqual:p.provPath]) [profiles addObject:old];
    }
    cfg[@"profiles"] = profiles;
    cfg[@"active_profile"] = p.label;
    cfg[@"ignore_default_folder"] = @NO;
    cfg[@"signing_enabled"] = @YES;
    [self saveConfig:cfg];
    self.stagedPasswordFile = p.passwordFile ?: @"";
    [self setBanner:p.statusLine state:SLBannerActive];
    return YES;
}

- (void)tryActivate:(NSString *)explicitPassword force:(BOOL)force {
    if (!self.stagedP12.length && !self.stagedProv.length) {
        [self setBanner:@"Drag & drop .p12 and .mobileprovision here, or click Upload below." state:SLBannerIdle];
        return;
    }
    if (!self.stagedProv.length) {
        [self setBanner:[NSString stringWithFormat:@"Staged .p12: %@ — Now drag & drop or upload .mobileprovision",
                                                   self.stagedP12.lastPathComponent]
                  state:SLBannerStaged];
        return;
    }
    if (!self.stagedP12.length) {
        [self setBanner:[NSString stringWithFormat:@"Staged Profile: %@ — Now drag & drop or upload .p12 certificate",
                                                   self.stagedProv.lastPathComponent]
                  state:SLBannerStaged];
        return;
    }
    NSString *password = explicitPassword.length ? explicitPassword : (self.stagedPassword.length ? self.stagedPassword : nil);
    NSString *pwFile = self.stagedPasswordFile.length ? self.stagedPasswordFile : SLSiblingPasswordFile(self.stagedP12);
    NSError *error = nil;
    if ([self registerProfileWithPassword:password passwordFile:pwFile error:&error]) return;
    if (!password && !force) {
        [self setBanner:[NSString stringWithFormat:@"🔑 Files staged (%@ + %@). Enter .p12 password below and click Apply / Verify.",
                                                   self.stagedP12.lastPathComponent, self.stagedProv.lastPathComponent]
                  state:SLBannerNeedPassword];
    } else {
        [self setBanner:[NSString stringWithFormat:@"✗ Certificate unlock failed: %@", error.localizedDescription]
                  state:SLBannerError];
    }
}

- (void)stagePaths:(NSArray<NSString *> *)paths password:(NSString *)password {
    if (password.length) self.stagedPassword = password;
    for (NSString *raw in paths) {
        NSString *path = SLAbs(raw);
        if (SLIsDir(path)) {
            SLCertProfile *found = SLDiscoverFolder(path);
            if (found) {
                self.stagedP12 = found.p12Path;
                self.stagedProv = found.provPath;
                self.stagedPasswordFile = found.passwordFile ?: @"";
                continue;
            }
            NSString *p12 = SLFilesWithExtensions(path, @[ @"p12", @"pfx" ]).firstObject;
            NSString *prov = SLFilesWithExtensions(path, @[ @"mobileprovision", @"provisionprofile" ]).firstObject;
            if (p12) {
                self.stagedP12 = p12;
                self.stagedPasswordFile = SLSiblingPasswordFile(p12) ?: self.stagedPasswordFile;
            }
            if (prov) self.stagedProv = prov;
            continue;
        }
        if (!SLIsFile(path)) continue;
        NSString *ext = path.pathExtension.lowercaseString;
        if ([ext isEqual:@"p12"] || [ext isEqual:@"pfx"]) {
            // A different certificate never inherits the previous one's password file.
            if (![path isEqualToString:self.stagedP12]) self.stagedPasswordFile = @"";
            self.stagedP12 = path;
            self.stagedPasswordFile = SLSiblingPasswordFile(path) ?: self.stagedPasswordFile;
        } else if ([ext isEqual:@"mobileprovision"] || [ext isEqual:@"provisionprofile"]) {
            self.stagedProv = path;
        } else if ([ext isEqual:@"txt"]) {
            self.stagedPasswordFile = path;
        }
    }
    [self tryActivate:password force:NO];
}

- (void)applyP12:(NSString *)p12 provision:(NSString *)prov password:(NSString *)password {
    if (p12.length) {
        self.stagedP12 = SLAbs(p12);
        if (!self.stagedPasswordFile.length) self.stagedPasswordFile = SLSiblingPasswordFile(self.stagedP12) ?: @"";
    }
    if (prov.length) self.stagedProv = SLAbs(prov);
    if (password) self.stagedPassword = password;
    [self tryActivate:password force:YES];
}

- (void)clear {
    self.stagedP12 = self.stagedProv = self.stagedPasswordFile = self.stagedPassword = @"";
    NSMutableDictionary *cfg = self.loadConfig;
    cfg[@"profiles"] = @[];
    cfg[@"active_profile"] = NSNull.null;
    cfg[@"search_dirs"] = @[];
    cfg[@"ignore_default_folder"] = @YES;
    [self saveConfig:cfg];
    [self setBanner:@"Certificate cleared. Drag & drop .p12 and .mobileprovision here or click Upload." state:SLBannerIdle];
}

@end

NSString *SLFindZsign(void) {
    NSString *bundled = [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"zsign"];
    for (NSString *path in @[ bundled ?: @"", @"/opt/homebrew/bin/zsign", @"/usr/local/bin/zsign" ]) {
        if (path.length && [NSFileManager.defaultManager isExecutableFileAtPath:path]) return path;
    }
    return nil;
}

/// Bytes in every file under `dir` (zsign unpacks the app there while it works).
static unsigned long long SLBytesUnder(NSString *dir) {
    char *paths[] = {const_cast<char *>(dir.fileSystemRepresentation), nullptr};
    FTS *tree = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, nullptr);
    if (!tree) return 0;
    unsigned long long total = 0;
    while (FTSENT *entry = fts_read(tree)) {
        if (entry->fts_info == FTS_F) total += (unsigned long long)entry->fts_statp->st_size;
    }
    fts_close(tree);
    return total;
}

/// Unpacked and packed sizes of a zip, from its central directory.
static void SLZipSizes(NSString *zip, unsigned long long *unpacked, unsigned long long *packed) {
    *unpacked = *packed = 0;
    NSString *summary = nil;
    if (SLRun(@"/usr/bin/zipinfo", @[ @"-t", zip ], nil, &summary) != 0) return;
    NSRegularExpression *pattern = [NSRegularExpression
        regularExpressionWithPattern:@"(\\d+) bytes uncompressed, (\\d+) bytes compressed" options:0 error:nil];
    NSTextCheckingResult *m = [pattern firstMatchInString:summary options:0 range:NSMakeRange(0, summary.length)];
    if (!m) return;
    *unpacked = strtoull([summary substringWithRange:[m rangeAtIndex:1]].UTF8String, nullptr, 10);
    *packed = strtoull([summary substringWithRange:[m rangeAtIndex:2]].UTF8String, nullptr, 10);
}

/// Runs zsign, reporting progress from what it has written so far and stopping it
/// as soon as `cancelled` says so. Its output goes to a private file: a pipe
/// would fill up and stall zsign while nobody reads it.
static int SLRunSigner(NSString *zsign, NSArray<NSString *> *args, NSString *input, NSString *output, NSString *tempDir,
                       SLStageProgress progress, BOOL (^cancelled)(void), NSString **log) {
    unsigned long long unpacked = 0, packed = 0;
    if (progress) SLZipSizes(input, &unpacked, &packed);
    NSString *logPath = [tempDir stringByAppendingPathComponent:@"zsign.log"];
    [NSFileManager.defaultManager createFileAtPath:logPath contents:nil attributes:@{NSFilePosixPermissions : @0600}];
    NSFileHandle *logFile = [NSFileHandle fileHandleForWritingAtPath:logPath];
    NSTask *task = [NSTask new];
    task.executableURL = [NSURL fileURLWithPath:zsign];
    task.arguments = args;
    task.standardOutput = logFile;
    task.standardError = logFile;
    task.standardInput = [NSFileHandle fileHandleWithNullDevice];
    NSError *launchError = nil;
    if (![task launchAndReturnError:&launchError]) {
        if (log) *log = launchError.localizedDescription;
        return -1;
    }
    NSString *lastStep = nil;
    bool unpackedAll = false;  // signing rewrites files, so the temp size may dip again
    while (task.isRunning) {
        if (cancelled && cancelled()) {
            [task terminate];
            [task waitUntilExit];
            break;
        }
        [NSThread sleepForTimeInterval:0.4];
        if (!progress || !unpacked) continue;
        struct stat st;
        const unsigned long long written = stat(output.fileSystemRepresentation, &st) == 0 ? (unsigned long long)st.st_size : 0;
        NSString *stage = @"Packing:";
        unsigned long long percent;
        if (written) {  // level 1 output ends up about 2% larger than the input zip
            percent = MIN(99ULL, written * 100 / (packed + packed / 50 + 1));
        } else {
            const unsigned long long extracted = unpackedAll ? 0 : SLBytesUnder(tempDir);
            if (!unpackedAll && extracted < unpacked / 100 * 98) {
                stage = @"Unpacking:";
                percent = extracted * 100 / unpacked;
            } else {
                unpackedAll = true;
                stage = @"Signing, please wait...";
                percent = 0;
            }
        }
        percent -= percent % 5;  // a new line every 5% keeps Sideloadly's log readable
        NSString *step = [NSString stringWithFormat:@"%@ %llu", stage, percent];
        if (![step isEqualToString:lastStep]) {
            lastStep = step;
            progress(stage, percent, [stage hasPrefix:@"Signing"] ? 0 : 100);
        }
    }
    [logFile closeFile];
    if (log) *log = [NSString stringWithContentsOfFile:logPath usedEncoding:nil error:nil] ?: @"";
    if (cancelled && cancelled()) return -2;
    if (task.terminationStatus == 0 && progress) progress(@"Packing:", 100, 100);
    return task.terminationStatus;
}

BOOL SLSignIPA(SLCertProfile *profile, NSString *bundleIDMode, NSString *input, NSString *output,
               void (^log)(NSString *), SLStageProgress progress, BOOL (^cancelled)(void), NSError **error) {
    NSString *zsign = SLFindZsign();
    if (!zsign) {
        if (error) *error = SLError(@"zsign not found. Install it with: brew install zsign");
        return NO;
    }
    NSString *password = [profile resolvePassword:error];
    if (!password) return NO;
    if (profile.expiration && profile.expiration.timeIntervalSinceNow <= 0) {
        if (error) *error = SLError(@"The provisioning profile has expired");
        return NO;
    }
    // Level 1 deflates ~2.4x faster than level 6 on a 374 MB IPA, for ~5% bigger output;
    // the zsign pass dominates a certificate run, so keep this low.
    NSMutableArray *args = [@[ @"-k", profile.p12Path, @"-m", profile.provPath, @"-o", output, @"-z", @"1" ] mutableCopy];
    if (password.length) [args addObjectsFromArray:@[ @"-p", password ]];
    if ([bundleIDMode isEqual:@"match_profile"] && profile.profileBundleID.length &&
        ![profile.profileBundleID containsString:@"*"]) {
        [args addObjectsFromArray:@[ @"-b", profile.profileBundleID ]];
        log([NSString stringWithFormat:@"[Cert] Using the profile's bundle ID %@", profile.profileBundleID]);
    }
    NSString *tempDir = [output.stringByDeletingLastPathComponent
        stringByAppendingPathComponent:[output.lastPathComponent stringByAppendingString:@".zsign-tmp"]];
    [NSFileManager.defaultManager createDirectoryAtPath:tempDir
                            withIntermediateDirectories:YES
                                             attributes:@{NSFilePosixPermissions : @0700}
                                                  error:nil];
    [args addObjectsFromArray:@[ @"-t", tempDir, input ]];
    [NSFileManager.defaultManager removeItemAtPath:output error:nil];
    log([NSString stringWithFormat:@"[Cert] Signing with %@ (%@), profile '%@', %ld days left", profile.teamName,
                                   profile.teamID, profile.profileName, (long)profile.daysRemaining]);
    NSString *zout = nil;
    int rc = SLRunSigner(zsign, args, input, output, tempDir, progress, cancelled, &zout);
    [NSFileManager.defaultManager removeItemAtPath:tempDir error:nil];
    if (rc == -2) {
        [NSFileManager.defaultManager removeItemAtPath:output error:nil];
        if (error) *error = SLError(@"Cancelled");
        return NO;
    }
    NSDictionary *attrs = [NSFileManager.defaultManager attributesOfItemAtPath:output error:nil];
    if (rc != 0 || [attrs fileSize] == 0) {
        NSString *tail = zout.length > 600 ? [zout substringFromIndex:zout.length - 600] : zout;
        if (password.length) tail = [tail stringByReplacingOccurrencesOfString:password withString:@"••••"];
        if (error) *error = SLError([NSString stringWithFormat:@"zsign failed (exit %d): %@", rc, tail]);
        return NO;
    }
    NSString *listing = nil;
    SLRun(@"/usr/bin/zipinfo", @[ @"-1", output ], nil, &listing);
    if (![listing containsString:@".app/embedded.mobileprovision"] || ![listing containsString:@".app/_CodeSignature/CodeResources"]) {
        if (error) *error = SLError(@"Signed IPA is missing its signature or embedded profile");
        return NO;
    }
    log(@"[Cert] Signature and embedded profile verified");
    return YES;
}
