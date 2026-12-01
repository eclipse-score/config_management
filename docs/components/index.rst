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

Components
==========

.. toctree::
   :maxdepth: 1

   config_daemon/index
   config_provider/index

Overview
--------

- :need:`doc__config_management_config_daemon`: Central daemon that owns the on-target parameter
  database, loads and persists parameter sets through plugins and offers them via IPC.
- :need:`doc__config_management_config_provider`: Client library through which applications get
  and subscribe to parameter sets provided by ``ConfigDaemon``.
