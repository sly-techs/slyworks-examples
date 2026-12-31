#
# Sly Technologies SDK - slyworks-examples build
#
# Copyright (c) 2026 Sly Technologies Inc
# Author: Mark Bednarczyk
#
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# Overview
# --------
# Standalone consumer build of the SlyWorks examples. It finds the
# installed slypack-common, slypack-protocol-core, slypack-protocol-tcpip,
# slyworks-core, slyworks-backend-sim and slyworks-backend-dpdk
# packages, plus the optional slyworks-backend-napatech package when it is
# installed, builds the twenty-seven C examples in c/
# and the twenty-nine C++ examples in cpp/, and registers each example as a test.
#
# Start here
# ----------
# cmake -S . -B build -DCMAKE_PREFIX_PATH=<install prefix>
# cmake --build build
# ctest --test-dir build --output-on-failure
#
# See also
# --------
# README.md
# c/
# cpp/
#

cmake_minimum_required(VERSION 3.25)
project(sly_networks_examples VERSION 0.7.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT MSVC)
  add_compile_options(-Wall -Wextra -Werror)
endif()

find_package(slypack-common REQUIRED)
find_package(slypack-protocol-core REQUIRED)
find_package(slypack-protocol-tcpip REQUIRED)
find_package(slypack-protocol-infra REQUIRED)
find_package(slypack-protocol-web REQUIRED)
find_package(slyworks-core REQUIRED)
find_package(slyworks-backend-sim REQUIRED)
find_package(slyworks-backend-pcap REQUIRED)
find_package(slyworks-backend-dpdk REQUIRED)
# The Napatech backend is optional, so the examples also build when
# slyworks-backend-napatech is not installed.
find_package(slyworks-backend-napatech QUIET)
find_package(Threads REQUIRED)

#
# The executables find the shared libraries in the install prefix at run
# time, including libraries that are loaded only as dependencies.
#
get_target_property(_common_lib sly::common IMPORTED_LOCATION)
if(NOT _common_lib)
  get_target_property(_configs sly::common IMPORTED_CONFIGURATIONS)
  if(_configs)
    list(GET _configs 0 _config)
    get_target_property(_common_lib sly::common IMPORTED_LOCATION_${_config})
  endif()
endif()
get_filename_component(SLY_LIBRARY_DIR "${_common_lib}" DIRECTORY)
set(CMAKE_BUILD_RPATH "${SLY_LIBRARY_DIR}")

enable_testing()

#
# Every example is compiled, but a backend example is registered as a test
# only when the installed backend library is built with that backend rather
# than as a stub. A backend library built with its backend links the
# backend's own library (libpcap, DPDK or NTAPI). The Napatech examples
# also need Napatech hardware with a running NTAPI service, which loads the
# nt3gd driver.
#
function(sly_backend_links out target library_pattern)
  set(_lib "")
  get_target_property(_lib ${target} IMPORTED_LOCATION)
  if(NOT _lib)
    get_target_property(_configs ${target} IMPORTED_CONFIGURATIONS)
    if(_configs)
      list(GET _configs 0 _config)
      get_target_property(_lib ${target} IMPORTED_LOCATION_${_config})
    endif()
  endif()
  set(_linked FALSE)
  if(_lib AND EXISTS "${_lib}")
    get_filename_component(_real "${_lib}" REALPATH)
    find_program(SLY_READELF readelf)
    if(SLY_READELF)
      execute_process(COMMAND "${SLY_READELF}" -d "${_real}"
        OUTPUT_VARIABLE _dynamic ERROR_QUIET)
      string(FIND "${_dynamic}" "Shared library: [${library_pattern}" _needed)
      if(NOT _needed EQUAL -1)
        set(_linked TRUE)
      endif()
    endif()
  endif()
  set(${out} ${_linked} PARENT_SCOPE)
endfunction()

sly_backend_links(SLY_PCAP_BUILT sly::networks_pcap "libpcap")
sly_backend_links(SLY_DPDK_BUILT sly::networks_dpdk "librte_")
set(SLY_NAPATECH_BUILT FALSE)
if(TARGET sly::networks_napatech)
  sly_backend_links(SLY_NAPATECH_BUILT sly::networks_napatech "libntapi")
endif()

set(SLY_NAPATECH_HARDWARE FALSE)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND EXISTS "/sys/module/nt3gd")
  set(SLY_NAPATECH_HARDWARE TRUE)
endif()
set(SLY_NAPATECH_READY FALSE)
if(SLY_NAPATECH_BUILT AND SLY_NAPATECH_HARDWARE)
  set(SLY_NAPATECH_READY TRUE)
endif()

# Live libpcap capture needs CAP_NET_RAW (or root), so the live capture
# example runs as a test only when the configuring process holds it.
set(SLY_PCAP_LIVE FALSE)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND EXISTS "/proc/self/status")
  file(STRINGS "/proc/self/status" _capeff REGEX "^CapEff:")
  string(REGEX REPLACE "^CapEff:[ \t]*" "" _capeff "${_capeff}")
  math(EXPR _net_raw "(0x${_capeff} >> 13) & 1")
  if(_net_raw)
    set(SLY_PCAP_LIVE TRUE)
  endif()
endif()

message(STATUS "Example tests: pcap backend ${SLY_PCAP_BUILT}, DPDK backend ${SLY_DPDK_BUILT}, "
  "Napatech backend ${SLY_NAPATECH_BUILT}, Napatech hardware ${SLY_NAPATECH_HARDWARE}, "
  "live pcap permitted ${SLY_PCAP_LIVE}")

function(sly_add_example lang name)
  set(target ${lang}_${name})
  if(lang STREQUAL "c")
    add_executable(${target} c/${name}.c)
  else()
    add_executable(${target} cpp/${name}.cpp)
  endif()
  set(_libs
    sly::networks_dpdk
    sly::networks_pcap
    sly::networks_sim
    sly::networks
    sly::protocol_web
    sly::protocol_infra
    sly::protocol_tcpip
    sly::protocol_core
    sly::common
    Threads::Threads)
  if(TARGET sly::networks_napatech)
    list(PREPEND _libs sly::networks_napatech)
  endif()
  target_link_libraries(${target} PRIVATE ${_libs})
  if(UNIX AND NOT APPLE)
    # Keep every library linked, so that the TCP/IP text registration in
    # libslypack-protocol-tcpip is loaded even when no symbol of it is used.
    target_link_options(${target} PRIVATE "LINKER:--no-as-needed" "LINKER:--disable-new-dtags")
  endif()
  if(_run_${name})
    add_test(NAME ${target} COMMAND ${target})
    set_tests_properties(${target} PROPERTIES TIMEOUT 60)
  endif()
endfunction()

#
# The examples are numbered in bands of the 800-899 range:
#   800-819  Core and SIM
#   820-839  Protocols and dissection
#   840-859  PCAP
#   860-869  DPDK
#   870-879  Napatech
#   880-889  Future backends
#   890-899  Multi-backend and end-to-end
#
set(_examples
  # Core and SIM (800-819)
  ex801_basic_capture
  ex802_packet_text_format
  ex803_transmit_loopback
  ex804_forward
  ex805_tasks_and_sessions
  ex806_protocol_channel
  ex807_packet_descriptors
  # Protocols and dissection (820-839)
  ex820_manual_dissection
  ex821_protocol_stack_modes
  ex822_scope_registry_and_selector
  ex823_dispatch_tables_and_resolver
  ex824_token_channel_filtering
  # PCAP (840-859)
  ex840_pcap_devices_and_dump
  ex841_pcap_offline_capture
  ex842_pcap_offline_protocol_stack
  ex843_pcap_live_to_dump
  ex844_pcap_port_filter
  ex845_pcap_offline_bpf_and_dlt
  ex846_pcap_offline_tokens_and_artifacts
  ex847_pcap_offline_to_dump_rewrite
  # DPDK (860-869)
  ex860_dpdk_ports
  ex861_dpdk_capture_loopback
  ex862_dpdk_live_capture
  # Multi-backend and end-to-end (890-899)
  ex890_net_scope_bridge
)
# Napatech (870-879)
if(TARGET sly::networks_napatech)
  list(APPEND _examples
    ex870_napatech_ports
    ex871_napatech_loopback
    ex872_napatech_live_capture
  )
endif()
foreach(_name IN LISTS _examples)
  set(_run_${_name} TRUE)
  if(_name MATCHES "^ex84" AND NOT SLY_PCAP_BUILT)
    set(_run_${_name} FALSE)
  elseif(_name MATCHES "^ex86" AND NOT SLY_DPDK_BUILT)
    set(_run_${_name} FALSE)
  elseif(_name MATCHES "^ex87" AND NOT SLY_NAPATECH_READY)
    set(_run_${_name} FALSE)
  endif()
  if(_name STREQUAL "ex843_pcap_live_to_dump" AND NOT SLY_PCAP_LIVE)
    set(_run_${_name} FALSE)
  endif()
  sly_add_example(c ${_name})
  sly_add_example(cpp ${_name})
endforeach()

#
# ex810 is a C++ only example in the Core and SIM band (800-819): it shows
# Assign, HashPolicy, and lcore placement on the SIM backend.
#
set(_run_ex810_sim_assign_hash_lcore TRUE)
sly_add_example(cpp ex810_sim_assign_hash_lcore)

#
# ex811 is a C++ only example in the Core and SIM band (800-819): it shows
# SIM Transmit routing across multiple TX ports with tx_port and tx_ignore.
#
set(_run_ex811_sim_transmit_ports TRUE)
sly_add_example(cpp ex811_sim_transmit_ports)

#
# File rule check, when the workspace build modules are available next to
# this repository.
#
set(_checks "${CMAKE_CURRENT_SOURCE_DIR}/../slytechs-builds/cmake/SlyChecks.cmake")
if(EXISTS "${_checks}")
  add_test(NAME file_rules
    COMMAND ${CMAKE_COMMAND} -DCHECK_ROOT=${CMAKE_CURRENT_SOURCE_DIR} -P ${_checks})
endif()
