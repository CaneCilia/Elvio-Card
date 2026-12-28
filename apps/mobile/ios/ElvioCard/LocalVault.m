#if DEBUG
#import <React/RCTBridgeModule.h>

@interface RCT_EXTERN_MODULE(LocalVault, NSObject)
RCT_EXTERN_METHOD(request:(NSString *)input resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(lock)
@end
#endif