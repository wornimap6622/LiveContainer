//
//  Probe.m —— 探探视角环境自检（只读，零 hook，零副作用）
//  目的：把 guest 进程里真实可见的路径 / 设备 / 硬件 / 网络 / 时间戳
//       原样落盘，用来判定 LiveContainer 到底给了什么、还缺什么。
//

#import "EnvSpoof.h"
#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>

#import <sys/utsname.h>
#import <sys/proc.h>
#import <sys/sysctl.h>
#import <sys/stat.h>
#import <sys/mount.h>
#import <sys/time.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <net/if_dl.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <libproc.h>

#import <SystemConfiguration/CaptiveNetwork.h>
#import <CoreTelephony/CTTelephonyNetworkInfo.h>
#import <CoreTelephony/CTCarrier.h>
#import <AdSupport/ASIdentifierManager.h>

// MobileGestalt 私有查询（运行时 dlsym，避免链接期依赖）
typedef CFTypeRef (*MGCopyAnswer_t)(CFStringRef);
static MGCopyAnswer_t ES_MGCopyAnswer(void) {
    static MGCopyAnswer_t f = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *h = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY);
        if (!h) return;
        f = (MGCopyAnswer_t)dlsym(h, "MGCopyAnswer");
    });
    return f;
}

static id ES_MG(NSString *key) {
    MGCopyAnswer_t f = ES_MGCopyAnswer();
    if (!f) return nil;
    CFTypeRef v = f((__bridge CFStringRef)key);
    if (!v) return nil;
    id obj = (__bridge_transfer id)v;
    return obj;
}

// ---------- 基础工具 ----------

NSString *ESOutputDir(void) {
    static NSString *dir = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *home = NSHomeDirectory();
        if (home.length) dir = [home stringByAppendingPathComponent:@"Documents"];
        if (!dir || ![[NSFileManager defaultManager] fileExistsAtPath:dir]) {
            dir = NSTemporaryDirectory();
        }
    });
    return dir;
}

void ESLog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[envspoof] %@", s);
}

static NSString *ESAgo(NSDate *d) {
    if (!d) return nil;
    return [NSString stringWithFormat:@"%.0f", -[d timeIntervalSinceNow]];
}

static NSString *ESTs(time_t t, long nsec) {
    if (t == 0) return @"0";
    struct tm tmv;
    localtime_r(&t, &tmv);
    char buf[64];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tmv);
    return [NSString stringWithFormat:@"%ld|%s.%09ld", (long)t, buf, nsec];
}

static NSString *ESSysctlStr(const char *name) {
    size_t size = 0;
    if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size == 0) return nil;
    char *buf = calloc(1, size + 1);
    if (!buf) return nil;
    int r = sysctlbyname(name, buf, &size, NULL, 0);
    NSString *out = nil;
    if (r == 0) out = [NSString stringWithUTF8String:buf];
    free(buf);
    return out;
}

static NSNumber *ESSysctlNum(const char *name) {
    uint64_t v = 0;
    size_t size = sizeof(v);
    if (sysctlbyname(name, &v, &size, NULL, 0) != 0) return nil;
    return @(v);
}

// ---------- 采集：路径 ----------

static NSDictionary *ESCollectPaths(void) {
    NSMutableDictionary *d = [NSMutableDictionary dictionary];

    d[@"NSHomeDirectory"] = NSHomeDirectory() ?: @"";
    d[@"NSTemporaryDirectory"] = NSTemporaryDirectory() ?: @"";
    d[@"NSBundle.bundlePath"] = NSBundle.mainBundle.bundlePath ?: @"";
    d[@"NSBundle.executablePath"] = NSBundle.mainBundle.executablePath ?: @"";
    d[@"NSBundle.bundleIdentifier"] = NSBundle.mainBundle.bundleIdentifier ?: @"";

    char exe[PATH_MAX * 2] = {0};
    uint32_t sz = sizeof(exe);
    if (_NSGetExecutablePath(exe, &sz) == 0) d[@"_NSGetExecutablePath"] = @(exe);

    char pp[PATH_MAX * 2] = {0};
    int r = proc_pidpath(getpid(), pp, sizeof(pp));
    d[@"proc_pidpath"] = (r > 0) ? @(pp) : @"";

    Dl_info info;
    if (dladdr((void *)&ESCollectPaths, &info) && info.dli_fname) {
        d[@"dladdr.self"] = @(info.dli_fname);
    }
    Dl_info mi;
    if (dladdr((void *)_dyld_get_image_header(0), &mi) && mi.dli_fname) {
        d[@"dladdr.mainImage"] = @(mi.dli_fname);
    }

    d[@"NSProcessInfo.processName"] = NSProcessInfo.processInfo.processName ?: @"";
    d[@"NSProcessInfo.arguments"] = NSProcessInfo.processInfo.arguments ?: @[];

    return d;
}

// ---------- 采集：环境变量 ----------

static NSDictionary *ESCollectEnv(void) {
    NSDictionary *env = NSProcessInfo.processInfo.environment ?: @{};
    NSArray *keys = @[@"HOME", @"CFFIXED_USER_HOME", @"TMPDIR", @"TMP",
                      @"LC_HOME_PATH", @"LP_HOME_PATH", @"LC_GLOBAL_TWEAKS_FOLDER",
                      @"LCTweakFolder", @"DYLD_INSERT_LIBRARIES", @"SIMULATOR_UDID"];
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    for (NSString *k in keys) {
        NSString *v = env[k];
        if (v) d[k] = v;
    }
    d[@"__env_count"] = @(env.count);
    return d;
}

// ---------- 采集：dyld 镜像（看 LC 是否被隐藏） ----------

static NSDictionary *ESCollectImages(void) {
    uint32_t count = _dyld_image_count();
    NSMutableArray *arr = [NSMutableArray array];
    NSInteger lcHit = 0, tlHit = 0, xhHit = 0, esHit = 0, subHit = 0;
    for (uint32_t i = 0; i < count; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (!nm) continue;
        NSString *s = @(nm);
        if ([s containsString:@"LiveContainer"]) lcHit++;
        if ([s containsString:@"TweakLoader"]) tlHit++;
        if ([s containsString:@"xh.dylib"] || [s containsString:@"XHSpoof"]) xhHit++;
        if ([s containsString:@"envspoof"]) esHit++;
        if ([s containsString:@"CydiaSubstrate"] || [s containsString:@"libsubstrate"]) subHit++;
        if (arr.count < 40) [arr addObject:s];
    }
    return @{
        @"image_count": @(count),
        @"livecontainer_images": @(lcHit),
        @"tweakloader_images": @(tlHit),
        @"xh_images": @(xhHit),
        @"envspoof_images": @(esHit),
        @"substrate_images": @(subHit),
        @"first40": arr,
    };
}

// ---------- 采集：设备 / 身份 ----------

static NSDictionary *ESCollectDevice(void) {
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    UIDevice *dev = UIDevice.currentDevice;

    d[@"UIDevice.name"] = dev.name ?: @"";
    d[@"UIDevice.model"] = dev.model ?: @"";
    d[@"UIDevice.localizedModel"] = dev.localizedModel ?: @"";
    d[@"UIDevice.systemName"] = dev.systemName ?: @"";
    d[@"UIDevice.systemVersion"] = dev.systemVersion ?: @"";
    d[@"UIDevice.userInterfaceIdiom"] = @(dev.userInterfaceIdiom);

    if (@available(iOS 16.0, *)) {
        d[@"UIDevice.identifierForVendor"] = dev.identifierForVendor.UUIDString ?: @"";
    } else {
        d[@"UIDevice.identifierForVendor"] = dev.identifierForVendor.UUIDString ?: @"";
    }

    // LC 的 IDFV hook 打的是这个私有方法，单独读一次做对照
    @try {
        Class lsw = NSClassFromString(@"LSApplicationWorkspace");
        if (lsw) {
            id ws = [lsw performSelector:NSSelectorFromString(@"defaultWorkspace")];
            if ([ws respondsToSelector:NSSelectorFromString(@"deviceIdentifierForVendor")]) {
                id v = [ws performSelector:NSSelectorFromString(@"deviceIdentifierForVendor")];
                d[@"LSApplicationWorkspace.deviceIdentifierForVendor"] = v ? [v description] : @"";
            }
        }
    } @catch (NSException *e) {
        d[@"LSApplicationWorkspace.deviceIdentifierForVendor"] = @"exception";
    }

    @try {
        ASIdentifierManager *am = [ASIdentifierManager sharedManager];
        d[@"IDFA"] = am.advertisingIdentifier.UUIDString ?: @"";
        d[@"IDFA.trackingEnabled"] = @(am.isAdvertisingTrackingEnabled);
    } @catch (NSException *e) {
        d[@"IDFA"] = @"exception";
    }

    // NSProcessInfo 的系统版本（部分风控取这个而非 UIDevice）
    NSOperatingSystemVersion v = NSProcessInfo.processInfo.operatingSystemVersion;
    d[@"NSProcessInfo.osVersion"] = [NSString stringWithFormat:@"%ld.%ld.%ld", (long)v.majorVersion, (long)v.minorVersion, (long)v.patchVersion];
    d[@"NSProcessInfo.uptime"] = @(NSProcessInfo.processInfo.systemUptime);
    d[@"NSProcessInfo.physicalMemory"] = @(NSProcessInfo.processInfo.physicalMemory);

    // 屏幕
    if ([NSThread isMainThread]) {
        UIScreen *sc = UIScreen.mainScreen;
        d[@"UIScreen.bounds"] = NSStringFromCGRect(sc.bounds);
        d[@"UIScreen.nativeBounds"] = NSStringFromCGRect(sc.nativeBounds);
        d[@"UIScreen.scale"] = @(sc.scale);
        d[@"UIScreen.nativeScale"] = @(sc.nativeScale);
    }
    return d;
}

// ---------- 采集：硬件 ----------

static NSDictionary *ESCollectHardware(void) {
    NSMutableDictionary *d = [NSMutableDictionary dictionary];

    struct utsname u;
    if (uname(&u) == 0) {
        d[@"uname.sysname"] = @(u.sysname);
        d[@"uname.nodename"] = @(u.nodename);
        d[@"uname.release"] = @(u.release);
        d[@"uname.version"] = @(u.version);
        d[@"uname.machine"] = @(u.machine);
    }

    NSArray *sysKeys = @[@"hw.machine", @"hw.model", @"hw.targettype",
                         @"kern.osversion", @"kern.osproductversion",
                         @"kern.hostname", @"hw.memsize", @"hw.ncpu",
                         @"hw.cputype", @"hw.cpusubtype", @"hw.physicalcpu",
                         @"hw.logicalcpu", @"hw.pagesize", @"hw.cachelinesize"];
    for (NSString *k in sysKeys) {
        NSString *s = ESSysctlStr(k.UTF8String);
        if (s) d[k] = s;
    }
    NSArray *numKeys = @[@"hw.memsize", @"hw.ncpu", @"hw.physicalcpu", @"hw.logicalcpu", @"hw.cachelinesize"];
    for (NSString *k in numKeys) {
        NSNumber *n = ESSysctlNum(k.UTF8String);
        if (n) d[[k stringByAppendingString:@"#num"]] = n;
    }

    struct timeval bt = {0};
    size_t btsz = sizeof(bt);
    if (sysctlbyname("kern.boottime", &bt, &btsz, NULL, 0) == 0) {
        d[@"kern.boottime"] = ESTs(bt.tv_sec, (long)bt.tv_usec * 1000);
        d[@"kern.boottime.epoch"] = @(bt.tv_sec);
    }

    // 磁盘
    NSError *err = nil;
    NSDictionary *attr = [[NSFileManager defaultManager] attributesOfFileSystemForPath:NSHomeDirectory() error:&err];
    if (attr) {
        d[@"disk.totalBytes"] = attr[NSFileSystemSize] ?: @0;
        d[@"disk.freeBytes"] = attr[NSFileSystemFreeSize] ?: @0;
        d[@"disk.totalGB"] = @( [attr[NSFileSystemSize] doubleValue] / 1e9 );
    }

    // MobileGestalt（风控常用的一批硬件/型号字段）
    NSArray *mgKeys = @[@"ProductType", @"ProductVersion", @"BuildVersion",
                        @"UniqueDeviceID", @"SerialNumber", @"InternationalMobileEquipmentIdentity",
                        @"InternationalMobileEquipmentIdentity2", @"WifiAddress",
                        @"BluetoothAddress", @"EthernetMacAddress", @"RegionCode",
                        @"DeviceClassNumber", @"DeviceColor", @"HardwareModel",
                        @"MainScreenWidth", @"MainScreenHeight", @"DiskUsage",
                        @"TotalAvailableSystemMemory", @"UserAssignedDeviceName",
                        @"MarketingName", @"DeviceSupportsAlwaysOnDisplay"];
    NSMutableDictionary *mg = [NSMutableDictionary dictionary];
    for (NSString *k in mgKeys) {
        id v = ES_MG(k);
        if (v) mg[k] = [v description];
    }
    d[@"MobileGestalt"] = mg;

    return d;
}

// ---------- 采集：网络 ----------

static NSDictionary *ESCollectNetwork(void) {
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    NSMutableArray *ifs = [NSMutableArray array];

    struct ifaddrs *head = NULL;
    if (getifaddrs(&head) == 0) {
        for (struct ifaddrs *p = head; p; p = p->ifa_next) {
            if (!p->ifa_name || !p->ifa_addr) continue;
            NSString *name = @(p->ifa_name);
            int fam = p->ifa_addr->sa_family;
            if (fam == AF_INET) {
                char ip[INET_ADDRSTRLEN] = {0};
                struct sockaddr_in *sin = (struct sockaddr_in *)p->ifa_addr;
                inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
                [ifs addObject:@{@"if": name, @"family": @"inet", @"addr": @(ip)}];
            } else if (fam == AF_INET6) {
                char ip[INET6_ADDRSTRLEN] = {0};
                struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)p->ifa_addr;
                inet_ntop(AF_INET6, &sin6->sin6_addr, ip, sizeof(ip));
                [ifs addObject:@{@"if": name, @"family": @"inet6", @"addr": @(ip)}];
            } else if (fam == AF_LINK) {
                struct sockaddr_dl *sdl = (struct sockaddr_dl *)p->ifa_addr;
                unsigned char *mac = (unsigned char *)LLADDR(sdl);
                if (sdl->sdl_alen == 6) {
                    NSString *m = [NSString stringWithFormat:@"%02x:%02x:%02x:%02x:%02x:%02x",
                                   mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]];
                    [ifs addObject:@{@"if": name, @"family": @"link", @"mac": m}];
                }
            }
        }
        freeifaddrs(head);
    }
    d[@"interfaces"] = ifs;

    // SSID / BSSID
    @try {
        CFArrayRef list = CNCopySupportedInterfaces();
        NSMutableArray *wifi = [NSMutableArray array];
        if (list) {
            for (CFIndex i = 0; i < CFArrayGetCount(list); i++) {
                CFStringRef ifn = CFArrayGetValueAtIndex(list, i);
                CFDictionaryRef info = CNCopyCurrentNetworkInfo(ifn);
                if (info) {
                    [wifi addObject:[(__bridge NSDictionary *)info copy]];
                    CFRelease(info);
                }
            }
            CFRelease(list);
        }
        d[@"cncopy"] = wifi;
    } @catch (NSException *e) {
        d[@"cncopy"] = @"exception";
    }

    // 运营商
    @try {
        CTTelephonyNetworkInfo *ni = [[CTTelephonyNetworkInfo alloc] init];
        NSMutableDictionary *car = [NSMutableDictionary dictionary];
        NSDictionary *providers = nil;
        if ([ni respondsToSelector:@selector(serviceSubscriberCellularProviders)]) {
            providers = [ni performSelector:@selector(serviceSubscriberCellularProviders)];
        }
        for (NSString *k in providers) {
            CTCarrier *c = providers[k];
            car[k] = @{
                @"carrierName": c.carrierName ?: @"",
                @"mobileCountryCode": c.mobileCountryCode ?: @"",
                @"mobileNetworkCode": c.mobileNetworkCode ?: @"",
                @"isoCountryCode": c.isoCountryCode ?: @"",
                @"allowsVOIP": @(c.allowsVOIP),
            };
        }
        d[@"carrier"] = car;
        d[@"carrier.currentRadioAccessTechnology"] = ni.currentRadioAccessTechnology ?: @"";
        if (@available(iOS 12.0, *)) {
            d[@"carrier.dataServiceIdentifier"] = ni.dataServiceIdentifier ?: @"";
        }
    } @catch (NSException *e) {
        d[@"carrier"] = @"exception";
    }

    return d;
}

// ---------- 采集：时间戳（mct / vct / systemFileTime 的实际来源） ----------

static NSDictionary *ESStatPath(NSString *path) {
    struct stat st;
    if (stat(path.fileSystemRepresentation, &st) != 0) {
        return @{@"exists": @NO};
    }
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    d[@"exists"] = @YES;
    d[@"birth"] = ESTs(st.st_birthtimespec.tv_sec, st.st_birthtimespec.tv_nsec);
    d[@"birth.epoch"] = @(st.st_birthtimespec.tv_sec);
    d[@"mtime"] = ESTs(st.st_mtimespec.tv_sec, st.st_mtimespec.tv_nsec);
    d[@"mtime.epoch"] = @(st.st_mtimespec.tv_sec);
    d[@"ctime"] = ESTs(st.st_ctimespec.tv_sec, st.st_ctimespec.tv_nsec);
    d[@"ctime.epoch"] = @(st.st_ctimespec.tv_sec);
    return d;
}

static NSDictionary *ESCollectTimes(void) {
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    NSArray *paths = @[@"/var/mobile",
                       @"/var/mobile/Library",
                       @"/var/mobile/Containers",
                       @"/var/mobile/Containers/Data",
                       @"/var/mobile/Containers/Data/Application",
                       NSHomeDirectory(),
                       [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"],
                       [NSHomeDirectory() stringByAppendingPathComponent:@"Library"],
                       NSBundle.mainBundle.bundlePath];
    for (NSString *p in paths) {
        if (!p.length) continue;
        d[p] = ESStatPath(p);
    }
    return d;
}

// ---------- 采集：越狱 / 注入痕迹 ----------

static NSDictionary *ESCollectTraces(void) {
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    NSArray *jbPaths = @[@"/Applications/Cydia.app", @"/var/jb", @"/usr/sbin/sshd",
                         @"/etc/apt", @"/usr/lib/libsubstrate.dylib",
                         @"/usr/lib/systemhook.dylib", @"/bin/bash", @"/usr/bin/ssh",
                         @"/private/var/lib/dpkg", @"/var/mobile/Library/Preferences/com.apple.springboard.plist"];
    NSMutableArray *hit = [NSMutableArray array];
    for (NSString *p in jbPaths) {
        if (access(p.fileSystemRepresentation, F_OK) == 0) [hit addObject:p];
    }
    d[@"jailbreak_paths_hit"] = hit;

    d[@"substrate_dlopen"] = dlopen("/usr/lib/libsubstrate.dylib", RTLD_LAZY) ? @"ok" : @"nil";

    // 是否正被调试（只读探针，绝不调用 PT_DENY_ATTACH，避免影响 LC 的 JITLess）
    struct kinfo_proc kp;
    size_t kplen = sizeof(kp);
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
    BOOL traced = NO;
    if (sysctl(mib, 4, &kp, &kplen, NULL, 0) == 0) {
        traced = (kp.kp_proc.p_flag & P_TRACED) != 0;
    }
    d[@"being_traced"] = @(traced);
    d[@"getppid"] = @(getppid());
    d[@"getpid"] = @(getpid());
    return d;
}

// ---------- 采集：LC 下发给 guest 的配置 ----------

static NSDictionary *ESCollectLCConfig(void) {
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    NSString *home = NSHomeDirectory();
    NSFileManager *fm = NSFileManager.defaultManager;

    NSString *ciPath = [home stringByAppendingPathComponent:@"LCContainerInfo.plist"];
    NSDictionary *ci = [NSDictionary dictionaryWithContentsOfFile:ciPath];
    d[@"LCContainerInfo"] = ci ?: @{};

    NSString *modelPath = [[home stringByAppendingPathComponent:@"Documents"] stringByAppendingPathComponent:@".xh_spoof_model.txt"];
    NSString *model = [NSString stringWithContentsOfFile:modelPath encoding:NSUTF8StringEncoding error:nil];
    d[@".xh_spoof_model.txt"] = model ?: @"";

    // Documents 下的 .xh_* 文件清单
    NSString *docDir = [home stringByAppendingPathComponent:@"Documents"];
    NSArray *list = [fm contentsOfDirectoryAtPath:docDir error:nil];
    NSMutableArray *xh = [NSMutableArray array];
    for (NSString *f in list) {
        if ([f hasPrefix:@".xh"] || [f hasPrefix:@"LC"]) [xh addObject:f];
    }
    d[@"Documents.xh_files"] = xh;

    // 容器顶层
    d[@"home_top"] = [fm contentsOfDirectoryAtPath:home error:nil] ?: @[];

    return d;
}

// ---------- 落盘 ----------

static void ESWriteJSON(NSString *name, NSDictionary *payload) {
    NSString *dir = ESOutputDir();
    if (!dir) return;
    [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *path = [dir stringByAppendingPathComponent:name];
    NSError *err = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:payload
                                                   options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys
                                                     error:&err];
    if (!data) {
        ESLog(@"serialize fail: %@", err);
        return;
    }
    BOOL ok = [data writeToFile:path atomically:YES];
    ESLog(@"wrote %@ (%lu bytes) ok=%d", path, (unsigned long)data.length, ok);
}

// ---------- 组装 ----------

static NSDictionary *ESBuildSnapshot(NSString *phase) {
    NSMutableDictionary *root = [NSMutableDictionary dictionary];
    root[@"phase"] = phase;
    root[@"envspoof_version"] = @"probe-0.1";
    root[@"timestamp"] = ESTs(time(NULL), 0);
    root[@"device_ab"] = @{
        @"paths": ESCollectPaths(),
        @"env": ESCollectEnv(),
        @"images": ESCollectImages(),
        @"device": ESCollectDevice(),
        @"hardware": ESCollectHardware(),
        @"network": ESCollectNetwork(),
        @"times": ESCollectTimes(),
        @"traces": ESCollectTraces(),
        @"lcconfig": ESCollectLCConfig(),
    };
    return root;
}

// ---------- 入口 ----------

__attribute__((constructor))
static void ESConstructor(void) {
#if ES_ENABLE_PROBE
    @autoreleasepool {
        ESLog(@"constructor, home=%@", NSHomeDirectory());

        // 阶段 1：尽早（可能已被其它 tweak hook 过）
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            @autoreleasepool {
                ESWriteJSON(@"lcprobe_early.json", ESBuildSnapshot(@"early"));
            }
        });

        // 阶段 2：等探探初始化完成后的稳定值（UI 项在主线程采）
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8.0 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @autoreleasepool {
                ESWriteJSON(@"lcprobe_final.json", ESBuildSnapshot(@"final"));
            }
        });
    }
#endif
}
