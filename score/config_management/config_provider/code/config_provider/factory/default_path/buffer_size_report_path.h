// *******************************************************************************
// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// See the NOTICE file(s) distributed with this work for additional
// information regarding copyright ownership.
//
// This program and the accompanying materials are made available under the
// terms of the Apache License Version 2.0 which is available at
// https://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0
// *******************************************************************************
#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_PROVIDER_CODE_CONFIG_PROVIDER_FACTORY_PATH_CONFIG_BUFFER_SIZE_REPORT_PATH_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_PROVIDER_CODE_CONFIG_PROVIDER_FACTORY_PATH_CONFIG_BUFFER_SIZE_REPORT_PATH_H

#include <string_view>

namespace score
{
namespace config_management
{
namespace config_provider
{

/// Deployed alongside the other ConfigDaemon config files (see
/// //ecu/xpad/xpad-shared/config/ipnext/isoc/config_management/config_daemon:buffer_size_report), produced by
/// //platform/aas/config_management/tools/buffer_size_calculator.
constexpr std::string_view kDefaultBufferSizeReportPath{"/platform/opt/ConfigDaemon/etc/buffer_size_report.json"};

}  // namespace config_provider
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_PROVIDER_CODE_CONFIG_PROVIDER_FACTORY_PATH_CONFIG_BUFFER_SIZE_REPORT_PATH_H
