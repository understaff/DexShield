cmake_minimum_required(VERSION 3.18.1)
project(dexshieldrasp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# .so con nombre "dexshieldrasp" -> System.loadLibrary("dexshieldrasp")
add_library(dexshieldrasp SHARED rasp.cpp)

# Endurecimiento del binario y tamaño mínimo.
target_compile_options(dexshieldrasp PRIVATE
    -fvisibility=hidden -ffunction-sections -fdata-sections -Os -fno-exceptions -fno-rtti)
target_link_options(dexshieldrasp PRIVATE -Wl,--gc-sections -Wl,--strip-all)

# JNI viene de la toolchain del NDK; solo se necesita el log de Android si se usa.
find_library(log-lib log)
target_link_libraries(dexshieldrasp ${log-lib})
