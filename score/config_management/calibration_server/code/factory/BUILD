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
    srcs = [],
    hdrs = [
        "i_factory.h",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/calibration_server:__subpackages__"],
    deps = [
        "//score/config_management/calibration_server/code/proxies:interface",
        "//score/config_management/calibration_server/code/request_handler:interface",
        "//score/config_management/calibration_server/code/rest_controller:interface",
        "//score/config_management/config_provider:config_provider_interface",
        "@score_baselibs//score/language/futurecpp",
        "@score_communication//score/mw/service",
    ],
)

cc_library(
    name = "factory_mock",
    testonly = True,
    srcs = [
        "factory_mock.cpp",
    ],
    hdrs = [
        "factory_mock.h",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/calibration_server:__subpackages__"],
    deps = [
        ":interface",
        "@googletest//:gtest",
    ],
)
