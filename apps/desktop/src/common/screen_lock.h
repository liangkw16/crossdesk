/*
 * @Author: DI JUNKUN
 * @Date: 2026-10-25
 * Copyright (c) 2026 by DI JUNKUN, All Rights Reserved.
 */

#ifndef _SCREEN_LOCK_H_
#define _SCREEN_LOCK_H_

#include <string>

namespace crossdesk {

// Called on the application thread. True means the OS accepted the request,
// not that the asynchronous transition to the lock screen has finished.
bool LockScreen();
enum class ScreenLockState { unknown, unlocked, locked };
ScreenLockState QueryScreenLock();

// Host-side automatic screen unlock (triggered by authorized remote os_unlock).
void TryAutoUnlockScreenWithPasswordAsync(std::string password);

// Controller-side per-remote OS unlock password storage (macOS Keychain).
bool HasRemoteOsPassword(const std::string& peer_key);
bool ReadRemoteOsPassword(const std::string& peer_key, std::string& out);
bool SaveRemoteOsPassword(const std::string& peer_key, const std::string& password);
bool ClearRemoteOsPassword(const std::string& peer_key);

}  // namespace crossdesk

#endif
