cmake_minimum_required(VERSION 3.10)
project(minibtc CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)   # optimizations matter for mining
endif()

add_executable(minibtc main.cpp)
