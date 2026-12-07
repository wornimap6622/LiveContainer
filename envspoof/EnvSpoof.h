#ifndef ENVSPOOF_H
#define ENVSPOOF_H

#import <Foundation/Foundation.h>

// 运行模式
//   ES_MODE_PROBE   : 只读自检，不 hook 任何东西，把探探视角的环境写盘
//   ES_MODE_SPOOF   : 自检 + 按 LC 容器配置下发值做伪装（第二阶段才启用）
#define ES_MODE_PROBE 0
#define ES_MODE_SPOOF 1

// 编译期固定的探针开关，验证版恒为 1
#ifndef ES_ENABLE_PROBE
#define ES_ENABLE_PROBE 1
#endif

// 探针输出目录（guest 沙盒 Documents）
NSString *ESOutputDir(void);
void ESLog(NSString *fmt, ...);

#endif
