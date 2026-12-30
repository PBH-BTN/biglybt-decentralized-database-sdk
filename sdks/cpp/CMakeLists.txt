cmake_minimum_required(VERSION 3.16)
project(biglybt_sdk LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED)
find_package(ZLIB REQUIRED)
find_package(Threads REQUIRED)

add_library(biglybt_sdk STATIC
    src/bencode.cpp
    src/crypto.cpp
    src/azdht.cpp
    src/ddb.cpp
    src/msgsync.cpp
    src/rating.cpp
    src/tags.cpp
    src/comments.cpp
)

target_include_directories(biglybt_sdk PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_options(biglybt_sdk PRIVATE
    -Wall -Wextra -Wno-deprecated-declarations -O2
)

target_link_libraries(biglybt_sdk PUBLIC
    OpenSSL::Crypto
    ZLIB::ZLIB
    Threads::Threads
)

add_executable(biglybt-sdk
    cli/main.cpp
)

target_compile_options(biglybt-sdk PRIVATE
    -Wall -Wextra -Wno-deprecated-declarations -O2
)

target_link_libraries(biglybt-sdk PRIVATE
    biglybt_sdk
)
