#import <Foundation/Foundation.h>

extern int extract(NSString* fileToExtract, NSString* extractionPath, NSProgress* progress);

// 2026-12-01 云连 1.4：导出当前容器的核心账号数据为 zip（电脑可直接解压）。
// 只收账号相关目录，跳过媒体/缓存大文件：
//   LCContainerInfo.plist
//   Library/Preferences
//   Library/Cookies
//   Library/Application Support
//   Library/Caches/*mmkv*
//   Documents（跳过 >20MB 与图片/音视频）
// 返回 0 成功；2 源目录不存在；3 无法创建 zip。
extern int LCZipCoreAccountData(NSString *containerDir, NSString *zipPath);
