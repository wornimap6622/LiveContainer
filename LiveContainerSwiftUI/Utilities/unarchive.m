#import "unarchive.h"

#include "archive.h"
#include "archive_entry.h"

static int
copy_data(struct archive *ar, struct archive *aw, NSProgress *progress)
{
  int r;
  const void *buff;
  size_t size;
  la_int64_t offset;

  for (;;) {
    r = archive_read_data_block(ar, &buff, &size, &offset);
    if (r == ARCHIVE_EOF)
      return (ARCHIVE_OK);
    if (r < ARCHIVE_OK)
      return (r);
    r = archive_write_data_block(aw, buff, size, offset);
    if (r < ARCHIVE_OK) {
      fprintf(stderr, "%s\n", archive_error_string(aw));
      return (r);
    }
    progress.completedUnitCount += size;
  }
}

int extract(NSString* fileToExtract, NSString* extractionPath, NSProgress* progress)
{
    struct archive *a;
    struct archive *ext;
    struct archive_entry *entry;
    int flags;
    int r;

    /* Select which attributes we want to restore. */
    flags = ARCHIVE_EXTRACT_TIME;
    flags |= ARCHIVE_EXTRACT_PERM;
    flags |= ARCHIVE_EXTRACT_ACL;
    flags |= ARCHIVE_EXTRACT_FFLAGS;

    // Calculate decompressed size
    a = archive_read_new();
    archive_read_support_format_all(a);
    archive_read_support_filter_all(a);
    if ((r = archive_read_open_filename(a, fileToExtract.fileSystemRepresentation, 10240))) {
        archive_read_free(a);
        return 1;
    }
    while ((r = archive_read_next_header(a, &entry)) != ARCHIVE_EOF) {
        if (r < ARCHIVE_OK)
            fprintf(stderr, "%s\n", archive_error_string(a));
        if (r < ARCHIVE_WARN) {
            archive_read_close(a);
            archive_read_free(a);
            return 1;
        }
        progress.totalUnitCount += archive_entry_size(entry);
    }
    archive_read_close(a);
    archive_read_free(a);

    // Re-open the archive and extract
    a = archive_read_new();
    archive_read_support_format_all(a);
    archive_read_support_filter_all(a);
    if ((r = archive_read_open_filename(a, fileToExtract.fileSystemRepresentation, 10240))) {
        archive_read_free(a);
        return 1;
    }
    ext = archive_write_disk_new();
    archive_write_disk_set_options(ext, flags);
    archive_write_disk_set_standard_lookup(ext);

    while ((r = archive_read_next_header(a, &entry)) != ARCHIVE_EOF) {
        if (r == ARCHIVE_EOF)
            break;
        if (r < ARCHIVE_OK)
            fprintf(stderr, "%s\n", archive_error_string(a));
        if (r < ARCHIVE_WARN)
            break;
        
        NSString* currentFile = [NSString stringWithUTF8String:archive_entry_pathname(entry)];
        NSString* fullOutputPath = [extractionPath stringByAppendingPathComponent:currentFile];
        //printf("extracting %@ to %@\n", currentFile, fullOutputPath);
        archive_entry_set_pathname(entry, fullOutputPath.fileSystemRepresentation);
        
        r = archive_write_header(ext, entry);
        if (r < ARCHIVE_OK)
            fprintf(stderr, "%s\n", archive_error_string(ext));
        else if (archive_entry_size(entry) > 0) {
            r = copy_data(a, ext, progress);
            if (r < ARCHIVE_OK)
                fprintf(stderr, "%s\n", archive_error_string(ext));
            if (r < ARCHIVE_WARN)
                break;
        }
        r = archive_write_finish_entry(ext);
        if (r < ARCHIVE_OK)
            fprintf(stderr, "%s\n", archive_error_string(ext));
        if (r < ARCHIVE_WARN)
            break;
    }
    archive_read_close(a);
    archive_read_free(a);
    archive_write_close(ext);
    archive_write_free(ext);
    
    return 0;
}

// ============================================================
// 云连 1.5：核心账号数据导出（zip）
// ============================================================
// 探探的登录态/账号数据在容器根下这几处：
//   Library/Preferences/*.plist      NSUserDefaults（含登录相关键）
//   Library/Cookies/*.binarycookies  Cookie
//   Library/Application Support/*    部分 SDK 落盘
//   Library/Caches/*mmkv*            探探 MMKV（mmuid、token 缓存）
//   Documents/mmkv                   Documents 下的 MMKV 目录
//   Documents/moment.extra.*         业务侧动态数据
//   Documents/txt_statistics.db      统计库
// Documents 只按上面的白名单收；媒体、缓存、LCContainerInfo.plist、插件落盘文件全部跳过。

static BOOL LCIsMediaFile(NSString *path) {
    static NSSet *exts = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        exts = [NSSet setWithArray:@[@"jpg",@"jpeg",@"png",@"gif",@"webp",@"heic",@"heif",
                                     @"mp4",@"mov",@"m4v",@"avi",@"mkv",
                                     @"amr",@"m4a",@"caf",@"mp3",@"aac",@"wav",@"ogg"]];
    });
    return [exts containsObject:path.pathExtension.lowercaseString];
}

// 插件自己落的东西一律不进包：XHSpoof 早期版本的 .xh_* 标记文件、
// 任何 xh_ 前缀的调试产物。换机导入时把这些带过去只会让新设备也带着痕迹。
static BOOL LCIsPluginFile(NSString *path) {
    NSString *name = path.lastPathComponent.lowercaseString;
    if ([name containsString:@".xh_"]) return YES;
    if ([name hasPrefix:@"xh_"]) return YES;
    if ([name containsString:@"xhspoof"]) return YES;
    return NO;
}

static int LCZipAddEntry(struct archive *a, NSString *full, NSString *rel) {
    NSDictionary *attr = [[NSFileManager defaultManager] attributesOfItemAtPath:full error:nil];
    if (!attr) return 0;
    if (LCIsPluginFile(full)) return 0;
    BOOL isDir = [attr[NSFileType] isEqual:NSFileTypeDirectory];
    unsigned long long size = [attr[NSFileSize] unsignedLongLongValue];
    if (!isDir) {
        if (size > 20ULL * 1024 * 1024) return 0;   // 单文件 >20MB 不收
        if (LCIsMediaFile(full)) return 0;          // 图片/音视频不收
    }
    struct archive_entry *e = archive_entry_new();
    if (!e) return 0;
    archive_entry_set_pathname(e, rel.fileSystemRepresentation);
    NSDate *m = attr[NSFileModificationDate] ?: [NSDate date];
    archive_entry_set_mtime(e, (time_t)m.timeIntervalSince1970, 0);
    if (isDir) {
        archive_entry_set_filetype(e, AE_IFDIR);
        archive_entry_set_perm(e, 0755);
        archive_entry_set_size(e, 0);
    } else {
        archive_entry_set_filetype(e, AE_IFREG);
        archive_entry_set_perm(e, 0644);
        archive_entry_set_size(e, (la_int64_t)size);
    }
    int r = archive_write_header(a, e);
    if (r == ARCHIVE_OK && !isDir) {
        FILE *f = fopen(full.fileSystemRepresentation, "rb");
        if (f) {
            char buf[65536];
            size_t n = 0;
            while ((n = fread(buf, 1, sizeof buf, f)) > 0) {
                if (archive_write_data(a, buf, n) < 0) break;
            }
            fclose(f);
        }
    }
    archive_entry_free(e);
    return 1;
}

static void LCZipAddTree(struct archive *a, NSString *root, NSString *relRoot) {
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:root isDirectory:&isDir]) return;
    if (!isDir) { LCZipAddEntry(a, root, relRoot); return; }
    LCZipAddEntry(a, root, relRoot);
    NSDirectoryEnumerator *en = [fm enumeratorAtPath:root];
    for (NSString *sub in en) {
        // guest 容器里的 Data/Applications 是 LiveContainer 自己的东西，不属于账号数据
        if ([sub isEqualToString:@"Data"] || [sub isEqualToString:@"Applications"]) {
            [en skipDescendants];
            continue;
        }
        NSString *full = [root stringByAppendingPathComponent:sub];
        NSString *rel = [relRoot stringByAppendingPathComponent:sub];
        LCZipAddEntry(a, full, rel);
    }
}

// Documents 只白名单三样，其余全丢：
//   mmkv               探探 MMKV 落盘的默认目录（也兼容同名文件 / *.mmkv）
//   moment.extra.*     探探的动态/本地业务数据
//   txt_statistics.db  统计库
// 之前是整个 Documents 全打，几百 MB 的图片缓存也塞进去了，导出来的包装回去还容易带脏数据。
static BOOL LCIsWantedDocItem(NSString *name) {
    NSString *low = name.lowercaseString;
    if ([low isEqualToString:@"mmkv"]) return YES;
    if ([low hasSuffix:@".mmkv"]) return YES;
    if ([low hasPrefix:@"moment.extra."]) return YES;
    if ([low isEqualToString:@"txt_statistics.db"]) return YES;
    return NO;
}

static void LCZipAddDocs(struct archive *a, NSString *docsRoot) {
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:docsRoot isDirectory:&isDir] || !isDir) return;
    NSArray<NSString *> *names = [fm contentsOfDirectoryAtPath:docsRoot error:nil];
    for (NSString *name in names) {
        if (!LCIsWantedDocItem(name)) continue;
        NSString *full = [docsRoot stringByAppendingPathComponent:name];
        LCZipAddTree(a, full, [@"Documents" stringByAppendingPathComponent:name]);
    }
}

int LCZipCoreAccountData(NSString *containerDir, NSString *zipPath) {
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:containerDir]) return 2;

    struct archive *a = archive_write_new();
    if (!a) return 3;
    archive_write_set_format_zip(a);
    archive_write_set_options(a, "zip:compression=deflate");
    if (archive_write_open_filename(a, zipPath.fileSystemRepresentation) != ARCHIVE_OK) {
        archive_write_free(a);
        return 3;
    }

    NSArray<NSString *> *trees = @[@"Library/Preferences",
                                   @"Library/Cookies",
                                   @"Library/Application Support"];
    for (NSString *t in trees) {
        LCZipAddTree(a, [containerDir stringByAppendingPathComponent:t], t);
    }

    // Documents 走白名单，不再整目录打包
    LCZipAddDocs(a, [containerDir stringByAppendingPathComponent:@"Documents"]);

    // MMKV：探探把账号缓存放在 Caches 下（mmkv / *.mmkv 两种形态都收）
    NSString *caches = [containerDir stringByAppendingPathComponent:@"Library/Caches"];
    for (NSString *name in [fm contentsOfDirectoryAtPath:caches error:nil]) {
        if ([name.lowercaseString containsString:@"mmkv"]) {
            LCZipAddTree(a, [caches stringByAppendingPathComponent:name],
                         [@"Library/Caches" stringByAppendingPathComponent:name]);
        }
    }

    archive_write_close(a);
    archive_write_free(a);
    return 0;
}

// 2026-12-07 批量打包：单容器只收 /Documents 下白名单三样。
// 复用 LCIsWantedDocItem 的判定，但把范围从「Documents 整目录」收窄到
// 仅 mmkv / *.mmkv / moment.extra.* / txt_statistics.db，其他一概不要。
int LCZipDocWhitelist(NSString *containerDir, NSString *zipPath) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *docsRoot = [containerDir stringByAppendingPathComponent:@"Documents"];
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:docsRoot isDirectory:&isDir] || !isDir) return 2;

    struct archive *a = archive_write_new();
    if (!a) return 3;
    archive_write_set_format_zip(a);
    archive_write_set_options(a, "zip:compression=deflate");
    if (archive_write_open_filename(a, zipPath.fileSystemRepresentation) != ARCHIVE_OK) {
        archive_write_free(a);
        return 3;
    }

    // 只收 Documents 下白名单三样（走 LCZipAddDocs 的同一判定）
    LCZipAddDocs(a, docsRoot);

    archive_write_close(a);
    archive_write_free(a);
    return 0;
}

// 2026-12-07 批量打包：多个容器 → 各打一个内层 zip → 合成外层大 zip。
int LCZipBatchContainers(NSArray<NSString *> *containerDirs,
                         NSArray<NSString *> *labels,
                         NSString *outerZipPath) {
    if (containerDirs.count != labels.count || containerDirs.count == 0) return 4;

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *tmpRoot = [NSTemporaryDirectory() stringByAppendingPathComponent:
                         [NSString stringWithFormat:@"lcbatch_%@", [NSUUID UUID].UUIDString]];
    [fm createDirectoryAtPath:tmpRoot withIntermediateDirectories:YES attributes:nil error:nil];

    // 1) 每个容器先打一个内层 zip 到临时目录
    NSMutableArray<NSString *> *innerPaths = [NSMutableArray array];
    for (NSUInteger i = 0; i < containerDirs.count; i++) {
        NSString *dir = containerDirs[i];
        NSString *label = labels[i];
        NSString *safe = [label stringByReplacingOccurrencesOfString:@"/" withString:@"_"];
        NSString *inner = [tmpRoot stringByAppendingPathComponent:
                           [NSString stringWithFormat:@"%@.zip", safe]];
        int r = LCZipDocWhitelist(dir, inner);
        if (r != 0) {
            [fm removeItemAtPath:tmpRoot error:nil];
            return r;
        }
        [innerPaths addObject:inner];
    }

    // 2) 把所有内层 zip 作为条目写进外层 zip
    struct archive *a = archive_write_new();
    if (!a) { [fm removeItemAtPath:tmpRoot error:nil]; return 3; }
    archive_write_set_format_zip(a);
    archive_write_set_options(a, "zip:compression=deflate");
    if (archive_write_open_filename(a, outerZipPath.fileSystemRepresentation) != ARCHIVE_OK) {
        archive_write_free(a);
        [fm removeItemAtPath:tmpRoot error:nil];
        return 3;
    }

    for (NSUInteger i = 0; i < innerPaths.count; i++) {
        // 内层 zip 已经是压缩文件，直接按存储(store)写入外层，避免二次压缩无意义
        NSString *inner = innerPaths[i];
        NSString *entryName = [inner lastPathComponent];
        NSDictionary *attr = [fm attributesOfItemAtPath:inner error:nil];
        if (!attr) continue;

        struct archive_entry *e = archive_entry_new();
        if (!e) continue;
        archive_entry_set_pathname(e, entryName.fileSystemRepresentation);
        archive_entry_set_filetype(e, AE_IFREG);
        archive_entry_set_perm(e, 0644);
        NSDate *m = attr[NSFileModificationDate] ?: [NSDate date];
        archive_entry_set_mtime(e, (time_t)m.timeIntervalSince1970, 0);
        archive_entry_set_size(e, (la_int64_t)[attr[NSFileSize] unsignedLongLongValue]);

        if (archive_write_header(a, e) == ARCHIVE_OK) {
            FILE *f = fopen(inner.fileSystemRepresentation, "rb");
            if (f) {
                char buf[65536];
                size_t n = 0;
                while ((n = fread(buf, 1, sizeof buf, f)) > 0) {
                    if (archive_write_data(a, buf, n) < 0) break;
                }
                fclose(f);
            }
        }
        archive_entry_free(e);
    }

    archive_write_close(a);
    archive_write_free(a);
    [fm removeItemAtPath:tmpRoot error:nil];
    return 0;
}
