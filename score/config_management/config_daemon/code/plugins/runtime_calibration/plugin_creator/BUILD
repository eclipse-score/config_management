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

[
    cc_library(
        name = name,
        testonly = testonly,
        srcs = [
            "runtime_calibration_plugin_creator_impl.cpp",
        ],
        hdrs = [
            "runtime_calibration_plugin_creator_impl.h",
        ],
        features = COMPILER_WARNING_FEATURES,
        tags = tags,
        visibility = [
            "//score/config_management/config_daemon/code:__subpackages__",
        ],
        deps = [
            "//score/config_management/config_daemon/code/plugins:plugin",
            "//score/config_management/config_daemon/code/plugins:plugin_creator",
        ] + dependencies,
    )
    for name, testonly, tags, dependencies in [
        (
            "runtime_calibration_plugin_creator",
            False,
            ["FUSA"],
            [
                "//score/config_management/config_daemon/code/plugins/runtime_calibration/details:runtime_calibration_plugin_impl",
                "//score/config_management/config_daemon/code/plugins/runtime_calibration/factory/details:factory_impl",
                "//score/config_management/config_daemon/code/plugins/runtime_calibration/factory/project_factory/details:project_factory_impl",
            ],
        ),
        (
            "runtime_calibration_plugin_creator_for_unit_test",
            True,
            [],
            [
                "//score/config_management/config_daemon/code/plugins/runtime_calibration/details:runtime_calibration_plugin_impl_for_test",
                "//score/config_management/config_daemon/code/plugins/runtime_calibration/factory/details:factory_impl_for_test",
                "//score/config_management/config_daemon/code/plugins/runtime_calibration/factory/project_factory/details:project_factory_impl_for_test",
            ],
        ),
    ]
]

cc_gtest_unit_test(
    name = "unit_test",
    testonly = True,
    srcs = [
        "runtime_calibration_plugin_creator_test.cpp",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/config_daemon/code/plugins/runtime_calibration/plugin_creator:__pkg__"],
    deps = [
        ":runtime_calibration_plugin_creator_for_unit_test",
        "@score_baselibs//score/mw/log:console",
    ],
)

cc_unit_test_suites_for_host_and_qnx(
    name = "unit_tests",
    cc_unit_tests = [
        ":unit_test",
    ],
    visibility = ["//score/config_management/config_daemon/code/plugins/runtime_calibration:__pkg__"],
)
