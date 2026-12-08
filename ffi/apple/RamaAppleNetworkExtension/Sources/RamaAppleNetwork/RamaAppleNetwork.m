#import "RamaAppleNetwork.h"
#include <string.h>

#if !__has_feature(objc_arc)
#error This adapter requires ARC for the asynchronous buffer lifetimes.
#endif

nw_parameters_t rama_nw_tcp_parameters(void) {
    return nw_parameters_create_secure_tcp(NW_PARAMETERS_DISABLE_PROTOCOL,
                                           NW_PARAMETERS_DEFAULT_CONFIGURATION);
}

void rama_nw_tcp_send(nw_connection_t connection, NSData *data, bool final, bool complete,
                      void (^completion)(nw_error_t)) {
    // No payload copy: `data` is an immutable view of a TcpRetainedBuffer, whose
    // doc (WriterMemoryBudget.swift) lists why that is safe. Network.framework
    // reads the bytes after the send completion fires, so the destructor keeps
    // `data` alive until it releases them.
    // Name the concurrent destructor queue so TSan tracks publication of the
    // captured data and its Swift backing storage. A NULL queue bypasses that
    // tracking in the dispatch_data_create interceptor.
    dispatch_data_t content = data ? dispatch_data_create(data.bytes, data.length,
                                                          dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0),
                                                          ^{
                                                            (void)data;
                                                          })
                                   : NULL;
    nw_connection_send(connection, content,
                       final ? NW_CONNECTION_FINAL_MESSAGE_CONTEXT
                             : NW_CONNECTION_DEFAULT_MESSAGE_CONTEXT,
                       complete, completion ?: NW_CONNECTION_SEND_IDEMPOTENT_CONTENT);
}

void rama_nw_tcp_receive(nw_connection_t connection, uint32_t minimum, uint32_t maximum,
                         void (^completion)(NSData *, bool, nw_error_t)) {
    nw_connection_receive(
        connection, minimum, maximum,
        ^(dispatch_data_t content, nw_content_context_t context, bool complete, nw_error_t error) {
          NSData *data = nil;
          if (content) {
              const void *bytes = NULL;
              size_t count = 0;
              dispatch_data_t mapped = dispatch_data_create_map(content, &bytes, &count);
              if (mapped) {
                  data = [[NSData alloc] initWithBytesNoCopy:(void *)bytes
                                                      length:count
                                                 deallocator:^(void *buffer, NSUInteger length) {
                                                   (void)mapped;
                                                 }];
              }
          }
          completion(data, complete, error);
        });
}


@protocol RamaLegacyAddressEndpoint
+ (id)endpointWithAddress:(const struct sockaddr *)address;
- (const struct sockaddr *)address;
@end

static Class legacyAddressEndpointClass(void) {
    static Class type;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        type = NSClassFromString(@"NWAddressEndpoint");
    });
    return type;
}

static inline bool hasNativeAddressAccessor(id endpoint) {
    static bool hasAccessor;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        hasAccessor = [legacyAddressEndpointClass() instancesRespondToSelector:@selector(address)];
    });
    return hasAccessor && [endpoint isKindOfClass:legacyAddressEndpointClass()];
}

static inline bool isCompleteIPv6SocketAddress(const struct sockaddr *address) {
    return address != NULL && address->sa_family == AF_INET6
        && address->sa_len >= sizeof(struct sockaddr_in6);
}

id rama_nw_legacy_ipv6_endpoint(const struct sockaddr_in6 *address) {
    Class type = legacyAddressEndpointClass();
    if (![type respondsToSelector:@selector(endpointWithAddress:)]) {
        return nil;
    }
    return [(Class<RamaLegacyAddressEndpoint>)type endpointWithAddress:(const struct sockaddr *)address];
}

bool rama_nw_legacy_ipv6_address(id endpoint, struct sockaddr_in6 *address) {
    if (!hasNativeAddressAccessor(endpoint)) {
        return false;
    }
    const struct sockaddr *native = [(id<RamaLegacyAddressEndpoint>)endpoint address];
    if (!isCompleteIPv6SocketAddress(native)) {
        return false;
    }
    memcpy(address, native, sizeof(*address));
    return true;
}
