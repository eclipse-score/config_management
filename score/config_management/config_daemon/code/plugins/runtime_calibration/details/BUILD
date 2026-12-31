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
        name = "runtime_calibration_plugin_impl" + name,
        testonly = test_only,
        srcs = [
            "runtime_calibration_plugin_impl.cpp",
        ],
        hdrs = [
            "runtime_calibration_plugin_impl.h",
        ],
        features = COMPILER_WARNING_FEATURES,
        tags = tags,
        visibility = ["//score/config_management/config_daemon/code/plugins/runtime_calibration:__subpackages__"],
        deps = [
            "//score/config_management/config_daemon/code/data_model:parameterset_collection",
            "//score/config_management/config_daemon/code/plugins:plugin",
            "//score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_update_observer:interface",
            "//score/config_management/config_daemon/code/plugins/runtime_calibration/error",
            "//score/config_management/config_daemon/code/plugins/runtime_calibration/factory:interface",
            "@score_baselibs//score/mw/log:frontend",
        ] + dep,
    )
    for name, dep, tags, test_only in [
        (
            "",
            [],
            [
                "FUSA",
            ],
            False,
        ),
        (
            "_for_test",
            [],
            [],
            True,
        ),
    ]
]

cc_gtest_unit_test(
    name = "runtime_calibration_plugin_impl_test",
    srcs = [
        "runtime_calibration_plugin_impl_test.cpp",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/config_daemon/code/plugins:__subpackages__"],
    deps = [
        ":runtime_calibration_plugin_impl_for_test",
        "//score/config_management/config_daemon/code/data_model:parameterset_collection_manager_mock",
        "//score/config_management/config_daemon/code/data_model:parameterset_collection_mock",
        "//score/config_management/config_daemon/code/initial_qualifier_container:mock",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_enabler:mock",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_update_observer:mock",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/factory:mock",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/service_toggler:service_toggler_mock",
    ],
)

cc_unit_test_suites_for_host_and_qnx(
    name = "unit_tests",
    cc_unit_tests = [":runtime_calibration_plugin_impl_test"],
    visibility = ["//score/config_management/config_daemon/code/plugins/runtime_calibration:__pkg__"],
)
