// Federation Observatory - Apache License 2.0 - Copyright 2026 Summon Software Labs.
#pragma once

#if defined(_WIN32) || defined(__CYGWIN__)
// The shared library exports every symbol (WINDOWS_EXPORT_ALL_SYMBOLS). Marking whole
// classes with dllexport would also claim to export their standard library members.
#  define FO_API
#  define FO_HIDDEN
#elif defined(__GNUC__) || defined(__clang__)
#  define FO_API __attribute__((visibility("default")))
#  define FO_HIDDEN __attribute__((visibility("hidden")))
#else
#  define FO_API
#  define FO_HIDDEN
#endif

#define FO_VERSION_MAJOR 1
#define FO_VERSION_MINOR 0
#define FO_VERSION_PATCH 0
#define FO_VERSION_STRING "1.0.0"
