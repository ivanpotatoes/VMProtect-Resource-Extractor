cmake_minimum_required(VERSION 3.20)
project(VMProtectResourceExtractor LANGUAGES CXX)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_SOURCE_DIR}/dist")

add_executable(vmp-resource-extractor standalone/main.cpp)
target_compile_features(vmp-resource-extractor PRIVATE cxx_std_17)
if(MSVC)
  target_compile_options(vmp-resource-extractor PRIVATE /W4 /utf-8)
  set_property(TARGET vmp-resource-extractor PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
else()
  target_compile_options(vmp-resource-extractor PRIVATE -Wall -Wextra)
endif()
