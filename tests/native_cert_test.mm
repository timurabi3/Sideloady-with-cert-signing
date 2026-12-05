// native_cert_test.mm — drives src/slcert/native/slcert_cert.mm headlessly.
// Run only with an isolated home (CFFIXED_USER_HOME); see test_cert_signing.py.
//   argv[1] = folder holding a throwaway test .p12 + .mobileprovision (no PASSWORD.txt)
//   argv[2] = password of that throwaway .p12
//   argv[3] = input .ipa to sign with the real certificate folder (optional)
//   argv[4] = output .ipa
// Prints one JSON object. Passwords of real certificates are never printed.
#import <Foundation/Foundation.h>
#import "slcert_cert.h"

static NSString *stateName(SLBannerState s) {
    return @[ @"idle", @"staged", @"need_password", @"active", @"error" ][s];
}

int main(int argc, const char **argv) {
    @autoreleasepool {
        if (argc < 3 || !getenv("CFFIXED_USER_HOME")) {
            fprintf(stderr, "needs CFFIXED_USER_HOME and arguments\n");
            return 2;
        }
        NSMutableDictionary *out = [NSMutableDictionary dictionary];
        SLCertStore *store = SLCertStore.shared;

        // 1. An existing config.json (0.72 format) is picked up unchanged.
        SLCertProfile *existing = store.activeProfile;
        out[@"existing_team"] = existing.teamID ?: @"";
        out[@"existing_unlocks"] = @([existing resolvePassword:nil] != nil);
        out[@"signing_enabled_default"] = @(store.signingEnabled);

        // 2. Real certificate folder signs a real (dummy) IPA.
        if (argc >= 5 && existing) {
            NSMutableArray *logs = [NSMutableArray array];
            NSError *error = nil;
            NSMutableArray *stages = [NSMutableArray array];
            BOOL ok = SLSignIPA(existing, @"keep_original", @(argv[3]), @(argv[4]),
                                ^(NSString *line) { [logs addObject:line]; },
                                ^(NSString *stage, uint64_t done, uint64_t total) { [stages addObject:stage]; }, nil, &error);
            out[@"sign_ok"] = @(ok);
            out[@"sign_error"] = error.localizedDescription ?: @"";
            out[@"sign_log"] = logs;
            out[@"sign_stages"] = stages;
            // A cancelled run must fail and leave no output behind.
            NSString *cancelledOutput = [@(argv[4]) stringByAppendingString:@".cancelled.ipa"];
            NSError *cancelError = nil;
            BOOL cancelledOk = SLSignIPA(existing, @"keep_original", @(argv[3]), cancelledOutput,
                                         ^(NSString *line) {}, nil, ^BOOL { return YES; }, &cancelError);
            out[@"cancel_stops"] = @(!cancelledOk && [cancelError.localizedDescription isEqualToString:@"Cancelled"] &&
                                     ![NSFileManager.defaultManager fileExistsAtPath:cancelledOutput]);
        }

        // 3. Staging state machine with the throwaway certificate.
        NSString *folder = @(argv[1]);
        NSString *testPassword = @(argv[2]);
        NSString *p12 = [folder stringByAppendingPathComponent:@"throwaway.p12"];
        NSString *prov = [folder stringByAppendingPathComponent:@"throwaway.mobileprovision"];
        [store clear];
        out[@"after_clear"] = stateName(store.statusState);
        out[@"cleared_has_profile"] = @(store.activeProfile != nil);
        [store stagePaths:@[ p12 ] password:nil];
        out[@"after_p12"] = stateName(store.statusState);
        [store stagePaths:@[ prov ] password:nil];
        out[@"after_both_no_password"] = stateName(store.statusState);
        [store applyP12:p12 provision:prov password:@"wrong-password"];
        out[@"after_wrong_password"] = stateName(store.statusState);
        out[@"error_mentions_password"] = @([store.statusText containsString:@"wrong-password"]);
        [store applyP12:p12 provision:prov password:testPassword];
        out[@"after_right_password"] = stateName(store.statusState);
        SLCertProfile *active = store.activeProfile;
        out[@"active_team"] = active.teamID ?: @"";
        out[@"label_uses_nbsp"] = @(![active.label containsString:@" "]);

        // 4. Persisted settings.
        store.signingEnabled = NO;
        store.bundleIDMode = @"match_profile";
        out[@"disabled_persisted"] = @(!store.signingEnabled);
        out[@"bundle_mode_persisted"] = store.bundleIDMode;
        NSDictionary *attrs = [NSFileManager.defaultManager
            attributesOfItemAtPath:[NSHomeDirectory() stringByAppendingPathComponent:@".sideloadly-cert/config.json"]
                             error:nil];
        out[@"config_mode"] = [NSString stringWithFormat:@"%lo", (unsigned long)attrs.filePosixPermissions];

        NSData *json = [NSJSONSerialization dataWithJSONObject:out options:NSJSONWritingSortedKeys error:nil];
        fwrite(json.bytes, 1, json.length, stdout);
        printf("\n");
        return 0;
    }
}
