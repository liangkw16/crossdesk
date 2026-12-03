/*
 * @Author: DI JUNKUN
 * @Date: 2025-11-11
 * Copyright (c) 2025 by DI JUNKUN, All Rights Reserved.
 */

#include "version_checker.h"

namespace crossdesk {

std::optional<VersionInfo> CheckUpdate() {
  // Official update server disabled.
  return std::nullopt;
}

}  // namespace crossdesk
