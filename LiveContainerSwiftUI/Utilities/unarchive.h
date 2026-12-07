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

// 2026-12-07 云连批量打包：只打包单个容器 /Documents 下的白名单三样
//   mmkv（目录）+ *.mmkv（同名文件）
//   moment.extra.*
//   txt_statistics.db
// 其他一概不收。返回 0 成功；2 源 Documents 目录不存在；3 无法创建 zip。
extern int LCZipDocWhitelist(NSString *containerDir, NSString *zipPath);

// 2026-12-07 云连批量打包：把多个容器的 Documents 白名单各打一个内层 zip，
// 再把所有内层 zip 合成一个外层大 zip。containerDirs 与 labels 一一对应，
// 内层 zip 在外层 zip 里的条目名为 "<label>.zip"。
// 返回 0 全部成功；2 某容器 Documents 不存在；3 无法创建 zip；4 参数不匹配。
extern int LCZipBatchContainers(NSArray<NSString *> *containerDirs,
                                NSArray<NSString *> *labels,
                                NSString *outerZipPath);
