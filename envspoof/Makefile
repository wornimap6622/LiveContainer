# EnvSpoof —— LiveContainer 运行环境层伪装/自检模块（全新独立工程）
# 与旧 tweak/、spoof_global/ 无任何代码复用关系
TARGET := iphone:clang:latest:12.0
ARCHS := arm64 arm64e

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME = envspoof
envspoof_FILES = EnvSpoof.m Probe.m
envspoof_FRAMEWORKS = UIKit Foundation Security CoreTelephony AdSupport \
                      SystemConfiguration CoreLocation
envspoof_PRIVATE_FRAMEWORKS = MobileGestalt
envspoof_CFLAGS = -fobjc-arc -I$(THEOS_PROJECT_DIR) -Wno-everything
envspoof_LDFLAGS = -Wl,-no_fixup_chains -Wl,-install_name,@executable_path/envspoof.dylib -lc++ -lc++abi

include $(THEOS_MAKE_PATH)/library.mk

# rebuild trigger: workflow now present on branch
