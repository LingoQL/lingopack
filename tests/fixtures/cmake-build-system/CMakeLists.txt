cmake_minimum_required(VERSION 3.20)
project(hello NONE)
add_custom_target(app ALL
  COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_SOURCE_DIR}/out
  COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_SOURCE_DIR}/app.sh ${CMAKE_SOURCE_DIR}/out/run
  VERBATIM)
