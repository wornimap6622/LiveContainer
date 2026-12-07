//
//  EnvSpoof.m —— 模块主入口（第一阶段：仅自检）
//  说明：伪装逻辑（机型 / 路径 / IDFV / 时间戳）在验证数据回来后
//        追加到本文件，Probe.m 保持只读不变。
//

#import "EnvSpoof.h"
#import <UIKit/UIKit.h>

// 便于在 dyld 镜像列表 / 日志里核对加载的是哪一版
__attribute__((used)) static const char kEnvSpoofBuildTag[] =
    "envspoof:probe-0.1:no-hook:readonly";

__attribute__((constructor))
static void EnvSpoofEntry(void) {
    ESLog(@"envspoof loaded, tag=%s, mode=PROBE", kEnvSpoofBuildTag);
}
