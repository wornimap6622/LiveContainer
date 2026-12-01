#import <Foundation/Foundation.h>

extern int extract(NSString* fileToExtract, NSString* extractionPath, NSProgress* progress);

// 2026-12-01 云连 1.5：导出当前容器的核心账号数据为 zip（电脑可直接解压）。
//   Library/Preferences            全量
//   Library/Cookies                全量
//   Library/Application Support    全量
//   Library/Caches/*mmkv*          仅 mmkv 相关
//   Documents                      仅 mmkv / moment.extra.* / txt_statistics.db
// 不收：LCContainerInfo.plist、插件落盘文件（.xh_* / xh_* / *XHSpoof*）、
//       单文件 >20MB、图片音视频。
// 返回 0 成功；2 源目录不存在；3 无法创建 zip。
extern int LCZipCoreAccountData(NSString *containerDir, NSString *zipPath);
