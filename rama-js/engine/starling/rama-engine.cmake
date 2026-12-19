if(PROJECT_NAME STREQUAL "ComponentizeJS")
    set_property(TARGET builtin_componentize_embedding PROPERTY SOURCES
        "${CMAKE_CURRENT_LIST_DIR}/.build/sync-embedding.cpp")
    target_include_directories(builtin_componentize_embedding PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/embedding" "${CMAKE_CURRENT_LIST_DIR}")
    add_builtin(rama::js_engine::script_evaluator
        SRC "${CMAKE_CURRENT_LIST_DIR}/script-evaluator.cpp")
endif()
