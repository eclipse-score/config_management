# *******************************************************************************
# Copyright (c) 2026 Contributors to the Eclipse Foundation
#
# See the NOTICE file(s) distributed with this work for additional
# information regarding copyright ownership.
#
# This program and the accompanying materials are made available under the
# terms of the Apache License Version 2.0 which is available at
# https://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0
# *******************************************************************************

load("@rules_cc//cc:defs.bzl", "cc_library")
load("@score_baselibs//score/language/safecpp:toolchain_features.bzl", "COMPILER_WARNING_FEATURES")

cc_library(
    name = "interface",
    testonly = False,
    srcs = [
        "i_config_calibration_proxy.cpp",
    ],
    hdrs = [
        "i_config_calibration_proxy.h",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = [
        "//score/config_management/calibration_server/code:__subpackages__",
    ],
    deps = [
        "//score/config_management/calibration_server/code/error",
        "//score/config_management/config_provider/code/config_provider/factory:buffer_size_report",
        "@score_baselibs//score/result",
    ],
)

cc_library(
    name = "mock",
    testonly = True,
    srcs = ["config_calibration_proxy_mock.cpp"],
    hdrs = [
        "config_calibration_proxy_mock.h",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = [
        "//score/config_management/calibration_server/code:__subpackages__",
    ],
    deps = [
        ":interface",
        "@googletest//:gtest",
    ],
)
