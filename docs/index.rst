..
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

Config Management
=================

This repository is the `Eclipse S-CORE <https://eclipse.dev/score/>`_ implementation of the
`Configuration Management feature <https://eclipse-score.github.io/score/main/features/configuration/config_mgmt/index.html>`_.
It centralizes the storage, verification and update of configuration parameters on the target
and provides them to client applications:

- ``ConfigDaemon`` owns the on-target parameter database, loads and persists parameter sets and
  offers them via IPC.
- ``ConfigProvider`` is the client library through which applications get and subscribe to
  parameter sets.

The module is developed following the
`Eclipse S-CORE Process Description <https://github.com/eclipse-score/process_description>`_
up to ISO 26262 integrity level ASIL-B.

.. _documents_docs_feature_config_management:

Feature Documentation
---------------------

The Feature documentation covers the feature-level definition of Configuration Management, which
is maintained in the S-CORE platform.

.. toctree::
   :maxdepth: 1

   features/index

.. needtable::
   :filter: id in ["feat__config_mgmt", "doc__config_mgmt", "doc__config_mgmt_architecture"]
   :style: table
   :types: feat;document
   :columns: title;id;safety;security;status
   :colwidths: 25,35,15,15,15
   :sort: title

.. _documents_docs_module_config_management:

Module Documentation
--------------------

The Module documentation covers the module-level view, including the release note.

.. toctree::
   :maxdepth: 1

   module/index

.. needtable::
   :filter: docname is not None and docname.startswith("module/")
   :style: table
   :types: document
   :columns: title;id;safety;security;status
   :colwidths: 25,35,15,15,15
   :sort: title

.. _documents_docs_components_config_management:

Component Documentation
-----------------------

The Components documentation describes the individual components of the module:

.. toctree::
   :maxdepth: 1

   components/index

.. needtable::
   :filter: docname is not None and docname.startswith("components/")
   :style: table
   :types: document
   :columns: title;id;safety;security;status
   :colwidths: 25,35,15,15,15
   :sort: title

Quick Start - Building and Testing
----------------------------------

For build instructions and repository layout, refer to the
`README <https://github.com/eclipse-score/config_management/blob/main/README.md>`_ in the
`eclipse-score/config_management <https://github.com/eclipse-score/config_management>`_ repository.
The unit tests run on the host with:

.. code-block:: bash

   bazel test --config=host_gcc -- //score/config_management/... -//score/config_management/dependability/...

The documentation is built with ``bazel run //:docs`` (output in ``_build/``) or previewed with
``bazel run //:live_preview``.
