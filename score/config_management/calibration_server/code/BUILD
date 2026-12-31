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

load("@rules_cc//cc:defs.bzl", "cc_binary", "cc_test")
load("@score_baselibs//:bazel/unit_tests.bzl", "cc_unit_test_suites_for_host_and_qnx")
load("@score_baselibs//score/language/safecpp:toolchain_features.bzl", "COMPILER_WARNING_FEATURES")

cc_binary(
    name = "CalibrationServer",
    srcs = ["main.cpp"],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//visibility:public"],
    deps = [
        "//score/config_management/calibration_server/code/app",
        "//score/config_management/calibration_server/code/factory/details:factory",
        "@score_baselibs//score/json",
        "@score_lifecycle//score/launch_manager:lifecyclemanager_cc",
        "@score_lifecycle//score/launch_manager:runapplication_cc",
        # Links the mw::log backends (incl. DLT/remote); the libraries only depend on the frontend.
        "@score_logging//score/mw/log",
    ],
)

# Plain cc_test: main.cpp provides main(), so gtest_main must not be linked.
cc_test(
    name = "main_function_test",
    testonly = True,
    srcs = [
        "main.cpp",
        "main_test.cpp",
    ],
    features = COMPILER_WARNING_FEATURES,
    tags = ["unit"],
    deps = [
        "//score/config_management/calibration_server/code/app:app_for_unit_test",
        "//score/config_management/calibration_server/code/factory/details:factory",
        "@score_baselibs//score/json",
        "@score_lifecycle//score/launch_manager:mock_application_context_cc",
        "@score_lifecycle//score/launch_manager:mock_lifecycle_cc",
        "@score_lifecycle//score/launch_manager:runapplication_cc",
    ],
)

cc_unit_test_suites_for_host_and_qnx(
    name = "unit_tests",
    cc_unit_tests = [
        ":main_function_test",
    ],
    test_suites_from_sub_packages = [
        "//score/config_management/calibration_server/code/app:unit_tests",
        "//score/config_management/calibration_server/code/error:unit_tests",
        "//score/config_management/calibration_server/code/factory/details:unit_tests",
        "//score/config_management/calibration_server/code/proxies/details:unit_tests",
        "//score/config_management/calibration_server/code/request_handler/details:unit_tests",
        "//score/config_management/calibration_server/code/rest_controller/details:unit_tests",
    ],
    visibility = [
        "//score/config_management/calibration_server:__subpackages__",
    ],
)
