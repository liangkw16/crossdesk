/*
 * @Author: DI JUNKUN
 * @Date: 2026-10-25
 * Copyright (c) 2026 by DI JUNKUN, All Rights Reserved.
 */

#include "screen_lock.h"

#include <ApplicationServices/ApplicationServices.h>
#include <Carbon/Carbon.h>
#include <Security/Security.h>
#include <dlfcn.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "rd_log.h"

namespace crossdesk {

namespace {

const CFStringRef kRemoteOsPasswordService = CFSTR("cn.crossdesk.app.remote-os-password");

void SecureZero(void* data, size_t size) {
  if (!data || size == 0) return;
  volatile unsigned char* p = static_cast<volatile unsigned char*>(data);
  while (size--) *p++ = 0;
}

void SecureZeroString(std::string& s) {
  if (!s.empty()) {
    SecureZero(s.data(), s.size());
    s.clear();
  }
}

CFMutableDictionaryRef CreateKeychainQuery(CFStringRef service,
                                           CFStringRef account) {
  CFMutableDictionaryRef query = CFDictionaryCreateMutable(
      kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks,
      &kCFTypeDictionaryValueCallBacks);
  if (!query) return nullptr;
  CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
  CFDictionarySetValue(query, kSecAttrService, service);
  CFDictionarySetValue(query, kSecAttrAccount, account);
  return query;
}

CFStringRef CreateCfString(const std::string& value) {
  return CFStringCreateWithBytes(
      kCFAllocatorDefault,
      reinterpret_cast<const UInt8*>(value.data()),
      static_cast<CFIndex>(value.size()),
      kCFStringEncodingUTF8, false);
}

bool HasKeychainItem(CFStringRef service, CFStringRef account) {
  CFMutableDictionaryRef query = CreateKeychainQuery(service, account);
  if (!query) return false;
  CFDictionarySetValue(query, kSecReturnAttributes, kCFBooleanTrue);
  CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitOne);

  CFTypeRef result = nullptr;
  const OSStatus status = SecItemCopyMatching(query, &result);
  CFRelease(query);
  if (result) CFRelease(result);
  return status == errSecSuccess;
}

bool ReadKeychainItem(CFStringRef service, CFStringRef account, std::string& out) {
  out.clear();
  CFMutableDictionaryRef query = CreateKeychainQuery(service, account);
  if (!query) return false;
  CFDictionarySetValue(query, kSecReturnData, kCFBooleanTrue);
  CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitOne);

  CFTypeRef result = nullptr;
  const OSStatus status = SecItemCopyMatching(query, &result);
  CFRelease(query);
  if (status != errSecSuccess || !result) {
    if (status != errSecItemNotFound) {
      LOG_WARN("Failed to read password from Keychain: {}",
               static_cast<int>(status));
    }
    return false;
  }

  if (CFGetTypeID(result) == CFDataGetTypeID()) {
    CFDataRef data = static_cast<CFDataRef>(result);
    const CFIndex len = CFDataGetLength(data);
    if (len > 0) {
      out.assign(reinterpret_cast<const char*>(CFDataGetBytePtr(data)),
                 static_cast<size_t>(len));
    }
  }
  CFRelease(result);
  return !out.empty();
}

bool ClearKeychainItem(CFStringRef service, CFStringRef account) {
  CFMutableDictionaryRef query = CreateKeychainQuery(service, account);
  if (!query) return false;
  const OSStatus status = SecItemDelete(query);
  CFRelease(query);
  if (status != errSecSuccess && status != errSecItemNotFound) {
    LOG_WARN("Failed to delete password from Keychain: {}",
             static_cast<int>(status));
    return false;
  }
  return true;
}

bool SaveKeychainItem(CFStringRef service, CFStringRef account,
                      CFStringRef label, const std::string& password) {
  if (password.empty()) {
    return ClearKeychainItem(service, account);
  }
  CFDataRef data = CFDataCreate(
      kCFAllocatorDefault,
      reinterpret_cast<const UInt8*>(password.data()),
      static_cast<CFIndex>(password.size()));
  if (!data) return false;

  CFMutableDictionaryRef query = CreateKeychainQuery(service, account);
  if (!query) {
    CFRelease(data);
    return false;
  }

  CFMutableDictionaryRef update_attrs = CFDictionaryCreateMutable(
      kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks,
      &kCFTypeDictionaryValueCallBacks);
  CFDictionarySetValue(update_attrs, kSecValueData, data);

  OSStatus status = SecItemUpdate(query, update_attrs);
  CFRelease(update_attrs);

  if (status == errSecItemNotFound) {
    CFDictionarySetValue(query, kSecValueData, data);
    CFDictionarySetValue(query, kSecAttrLabel, label);
    status = SecItemAdd(query, nullptr);
  }

  CFRelease(query);
  CFRelease(data);
  if (status != errSecSuccess) {
    LOG_WARN("Failed to save password to Keychain: {}",
             static_cast<int>(status));
    return false;
  }
  return true;
}

void PostMouseEvent(CGEventSourceRef source, CGEventType type, CGPoint pt) {
  CGEventRef ev = CGEventCreateMouseEvent(source, type, pt, kCGMouseButtonLeft);
  if (!ev) return;
  CGEventPost(kCGHIDEventTap, ev);
  CFRelease(ev);
}

void ActivateLockScreen(CGEventSourceRef source) {
  // Mirror RustDesk activate_os: subtle move + left click to wake and focus
  // the lock screen password field.
  const CGPoint p0 = CGPointMake(0.0, 0.0);
  const CGPoint p1 = CGPointMake(3.0, 3.0);
  PostMouseEvent(source, kCGEventLeftMouseUp, p0);
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  PostMouseEvent(source, kCGEventMouseMoved, p0);
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  PostMouseEvent(source, kCGEventMouseMoved, p1);
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  PostMouseEvent(source, kCGEventLeftMouseDown, p1);
  PostMouseEvent(source, kCGEventLeftMouseUp, p1);
}

void TypePasswordAndReturn(CGEventSourceRef source, const std::string& password) {
  CFStringRef cf_str = CFStringCreateWithBytes(
      kCFAllocatorDefault,
      reinterpret_cast<const UInt8*>(password.data()),
      static_cast<CFIndex>(password.size()),
      kCFStringEncodingUTF8, false);
  if (!cf_str) {
    LOG_WARN("Auto unlock failed to convert password to UTF-16");
    return;
  }

  const CFIndex len = CFStringGetLength(cf_str);
  std::vector<UniChar> chars(static_cast<size_t>(len));
  if (len > 0) {
    CFStringGetCharacters(cf_str, CFRangeMake(0, len), chars.data());
  }
  CFRelease(cf_str);

  for (UniChar ch : chars) {
    CGEventRef down = CGEventCreateKeyboardEvent(source, 0, true);
    if (down) {
      CGEventSetFlags(down, static_cast<CGEventFlags>(0));
      CGEventKeyboardSetUnicodeString(down, 1, &ch);
      CGEventPost(kCGHIDEventTap, down);
      CFRelease(down);
    }
    CGEventRef up = CGEventCreateKeyboardEvent(source, 0, false);
    if (up) {
      CGEventSetFlags(up, static_cast<CGEventFlags>(0));
      CGEventKeyboardSetUnicodeString(up, 1, &ch);
      CGEventPost(kCGHIDEventTap, up);
      CFRelease(up);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(8));
  }

  if (!chars.empty()) {
    SecureZero(chars.data(), chars.size() * sizeof(UniChar));
  }

  std::this_thread::sleep_for(std::chrono::milliseconds(30));
  CGEventRef ret_down = CGEventCreateKeyboardEvent(source, kVK_Return, true);
  if (ret_down) {
    CGEventSetFlags(ret_down, static_cast<CGEventFlags>(0));
    CGEventPost(kCGHIDEventTap, ret_down);
    CFRelease(ret_down);
  }
  CGEventRef ret_up = CGEventCreateKeyboardEvent(source, kVK_Return, false);
  if (ret_up) {
    CGEventSetFlags(ret_up, static_cast<CGEventFlags>(0));
    CGEventPost(kCGHIDEventTap, ret_up);
    CFRelease(ret_up);
  }
}

std::atomic<bool> g_auto_unlock_in_progress{false};

}  // namespace

ScreenLockState QueryScreenLock() {
  const auto session = CGSessionCopyCurrentDictionary();
  if (!session) return ScreenLockState::unknown;
  const auto console = CFDictionaryGetValue(session, kCGSessionOnConsoleKey);
  const auto locked = CFDictionaryGetValue(session, CFSTR("CGSSessionScreenIsLocked"));
  const auto state = locked == kCFBooleanTrue ? ScreenLockState::locked
      : console == kCFBooleanTrue ? ScreenLockState::unlocked : ScreenLockState::unknown;
  CFRelease(session);
  return state;
}

bool LockScreen() {
  // macOS has no public immediate-lock API. Resolve login.framework at
  // runtime so an OS without this private entry point fails gracefully.
  static void* framework = dlopen(
      "/System/Library/PrivateFrameworks/login.framework/login",
      RTLD_LAZY | RTLD_LOCAL);
  using LockScreenFunction = int (*)();
  static const auto lock = framework
      ? reinterpret_cast<LockScreenFunction>(
            dlsym(framework, "SACLockScreenImmediate"))
      : nullptr;
  if (!lock) {
    LOG_WARN("macOS screen lock API is unavailable");
    return false;
  }
  const int result = lock();
  if (result != 0) LOG_WARN("macOS screen lock request failed: {}", result);
  return result == 0;
}

bool HasRemoteOsPassword(const std::string& peer_key) {
  if (peer_key.empty()) return false;
  CFStringRef account = CreateCfString(peer_key);
  if (!account) return false;
  const bool exists = HasKeychainItem(kRemoteOsPasswordService, account);
  CFRelease(account);
  return exists;
}

bool ReadRemoteOsPassword(const std::string& peer_key, std::string& out) {
  out.clear();
  if (peer_key.empty()) return false;
  CFStringRef account = CreateCfString(peer_key);
  if (!account) return false;
  const bool ok = ReadKeychainItem(kRemoteOsPasswordService, account, out);
  CFRelease(account);
  return ok;
}

bool SaveRemoteOsPassword(const std::string& peer_key,
                          const std::string& password) {
  if (peer_key.empty()) return false;
  CFStringRef account = CreateCfString(peer_key);
  if (!account) return false;
  const bool ok = SaveKeychainItem(kRemoteOsPasswordService, account,
                                   CFSTR("CrossDesk Remote OS Password"),
                                   password);
  CFRelease(account);
  return ok;
}

bool ClearRemoteOsPassword(const std::string& peer_key) {
  if (peer_key.empty()) return false;
  CFStringRef account = CreateCfString(peer_key);
  if (!account) return false;
  const bool ok = ClearKeychainItem(kRemoteOsPasswordService, account);
  CFRelease(account);
  return ok;
}

void TryAutoUnlockScreenWithPasswordAsync(std::string password) {
  if (password.empty()) return;
  if (QueryScreenLock() != ScreenLockState::locked) {
    SecureZeroString(password);
    return;
  }
  if (g_auto_unlock_in_progress.exchange(true)) {
    SecureZeroString(password);
    return;
  }

  std::thread([pwd = std::move(password)]() mutable {
    struct ResetGuard {
      std::string& secret;
      ~ResetGuard() {
        SecureZeroString(secret);
        g_auto_unlock_in_progress.store(false);
      }
    } reset_guard{pwd};

    CGEventSourceRef source =
        CGEventSourceCreate(kCGEventSourceStateHIDSystemState);
    ActivateLockScreen(source);
    std::this_thread::sleep_for(std::chrono::milliseconds(1200));

    // Re-check lock state immediately before typing so we never inject the OS
    // password into an already-unlocked desktop window.
    if (QueryScreenLock() != ScreenLockState::locked) {
      LOG_INFO("Auto unlock skipped: screen is no longer locked");
      if (source) CFRelease(source);
      return;
    }

    TypePasswordAndReturn(source, pwd);
    if (source) CFRelease(source);
    LOG_INFO("Submitted auto-unlock credentials to macOS lock screen");
  }).detach();
}

}  // namespace crossdesk
