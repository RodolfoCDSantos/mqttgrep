cmake_minimum_required(VERSION 3.10)
project(mqttgrep C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(Curses REQUIRED)

add_executable(mqttgrep src/main.c)
target_link_libraries(mqttgrep PRIVATE ${CURSES_LIBRARIES} pcap)
target_include_directories(mqttgrep PRIVATE ${CURSES_INCLUDE_DIRS})

target_compile_options(mqttgrep PRIVATE -Wall -Wextra)
