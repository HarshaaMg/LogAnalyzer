cmake_minimum_required(VERSION 3.10)
project(LogAnalyzerProject)

set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED True)

find_package(Threads REQUIRED)

add_executable(LogAnalyzer main.cpp)
target_link_libraries(LogAnalyzer Threads::Threads)
