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
load("@score_baselibs//:bazel/unit_tests.bzl", "cc_gtest_unit_test", "cc_unit_test_suites_for_host_and_qnx")
load("@score_baselibs//score/language/safecpp:toolchain_features.bzl", "COMPILER_WARNING_FEATURES")

cc_library(
    name = "config_calibration_service_reactor",
    srcs = ["config_calibration_service_reactor.cpp"],
    hdrs = ["config_calibration_service_reactor.h"],
    features = COMPILER_WARNING_FEATURES,
    tags = ["FFI"],
    visibility = [
        "//score/config_management/config_daemon/code:__subpackages__",
    ],
    deps = [
        "@score_baselibs//score/mw/log:frontend",
        "@score_baselibs//score/result",
    ],
)

cc_library(
    name = "config_calibration_service_reactor_mock",
    testonly = True,
    srcs = ["config_calibration_service_reactor_mock.cpp"],
    hdrs = ["config_calibration_service_reactor_mock.h"],
    features = COMPILER_WARNING_FEATURES,
    visibility = [
        "//score/config_management/config_daemon/code:__subpackages__",
    ],
    deps = [
        ":config_calibration_service_reactor",
        "@googletest//:gtest",
    ],
)

cc_library(
    name = "config_calibration_service",
    srcs = ["config_calibration_service.cpp"],
    hdrs = [
        "config_calibration_service.h",
        "config_calibration_service_skeleton.h",
    ],
    features = COMPILER_WARNING_FEATURES,
    tags = ["FUSA"],
    visibility = ["//score/config_management/config_daemon/code:__subpackages__"],
    deps = [
        ":config_calibration_service_reactor",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/services/error",
        "//score/config_management/lib/mw_com_types:config_calibration_type",
        "@score_baselibs//score/language/futurecpp",
        "@score_baselibs//score/result",
        "@score_communication//score/mw/com",
        "@score_communication//score/mw/service:managed_service",
    ],
)

cc_library(
    name = "config_calibration_service_skeleton_fake_for_unit_test",
    testonly = True,
    hdrs = ["fake/config_calibration_service_skeleton.h"],
    features = COMPILER_WARNING_FEATURES,
    include_prefix = "score/config_management/config_daemon/code/plugins/runtime_calibration/services",
    strip_include_prefix = "fake",
    visibility = ["//score/config_management/config_daemon/code:__subpackages__"],
    deps = [
        "//score/config_management/lib/mw_com_types:config_calibration_type",
        "@score_baselibs//score/result",
        "@score_communication//score/mw/com",
    ],
)

cc_library(
    name = "config_calibration_service_for_unit_test",
    testonly = True,
    srcs = ["config_calibration_service.cpp"],
    hdrs = ["config_calibration_service.h"],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/config_daemon/code:__subpackages__"],
    deps = [
        ":config_calibration_service_reactor_mock",
        ":config_calibration_service_skeleton_fake_for_unit_test",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/services/error",
        "//score/config_management/lib/mw_com_types:config_calibration_type",
        "@score_baselibs//score/language/futurecpp",
        "@score_baselibs//score/result",
        "@score_communication//score/mw/service:managed_service",
    ],
)

cc_gtest_unit_test(
    name = "config_calibration_service_test",
    srcs = ["config_calibration_service_test.cpp"],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/config_daemon:__subpackages__"],
    deps = [
        ":config_calibration_service_for_unit_test",
        ":config_calibration_service_reactor_mock",
        "@googletest//:gtest",
    ],
)

cc_library(
    name = "config_calibration_service_factory",
    srcs = ["config_calibration_service_factory.cpp"],
    hdrs = ["config_calibration_service_factory.h"],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/config_daemon/code:__subpackages__"],
    deps = [
        ":config_calibration_service",
        ":config_calibration_service_reactor",
        "@score_communication//score/mw/com",
        "@score_communication//score/mw/service:provided_services_container",
    ],
)

cc_library(
    name = "config_calibration_service_factory_for_unit_test",
    testonly = True,
    srcs = ["config_calibration_service_factory.cpp"],
    hdrs = ["config_calibration_service_factory.h"],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/config_daemon/code:__subpackages__"],
    deps = [
        ":config_calibration_service_for_unit_test",
        "@score_communication//score/mw/com",
        "@score_communication//score/mw/service:provided_services_container",
    ],
)

cc_unit_test_suites_for_host_and_qnx(
    name = "unit_tests",
    cc_unit_tests = [
        ":config_calibration_service_test",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/services/details:unit_test",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/services/error:unit_test",
    ],
    visibility = ["//score/config_management/config_daemon/code/plugins/runtime_calibration:__pkg__"],
)
