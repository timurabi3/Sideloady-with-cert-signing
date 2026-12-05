// slcert_main.mm — entry point of libslcert.dylib, loaded by an LC_LOAD_DYLIB
// that bin/sideloadly-cert-patcher adds to Sideloadly 0.80's executable.
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#import "slcert_engine.h"
#import "slcert_ui.h"

__attribute__((constructor)) static void SLCertInit(void) {
    @autoreleasepool {
        Dl_info info;
        if (!dladdr((const void *)&SLCertInit, &info) || !info.dli_fname) return;
        NSString *contents = [[[NSString stringWithUTF8String:info.dli_fname] stringByDeletingLastPathComponent]
            stringByDeletingLastPathComponent];
        NSData *data = [NSData dataWithContentsOfFile:[contents stringByAppendingPathComponent:@"Resources/slcert.json"]];
        NSDictionary *offsets = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
        NSString *why = nil;
        if (!SLEngineInstall(offsets, &why)) {
            // Fail safe: Sideloadly runs exactly like stock, minus certificate signing.
            NSLog(@"[SLCert] certificate engine disabled: %@", why);
        } else {
            NSLog(@"[SLCert] certificate engine ready");
        }
        SLStartCertificateUI();
    }
}
