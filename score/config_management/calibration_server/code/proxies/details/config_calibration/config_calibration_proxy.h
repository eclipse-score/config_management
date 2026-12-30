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

#ifndef SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_PROXIES_DETAILS_CONFIG_CALIBRATION_CONFIG_CALIBRATION_PROXY_H
#define SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_PROXIES_DETAILS_CONFIG_CALIBRATION_CONFIG_CALIBRATION_PROXY_H

#include "score/config_management/lib/mw_com_types/config_calibration_type.h"

namespace score::config_management::calibration_server
{
using ConfigCalibrationProxy = score::mw::com::AsProxy<config_management::ConfigCalibrationInterface>;
}

#endif  // SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_PROXIES_DETAILS_CONFIG_CALIBRATION_CONFIG_CALIBRATION_PROXY_H
