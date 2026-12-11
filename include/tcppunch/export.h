#ifndef TCPPUNCH_EXPORT_H
#define TCPPUNCH_EXPORT_H

#if defined(_WIN32) || defined(__CYGWIN__)
    #if defined(TCPPUNCH_BUILD_SHARED)
        #define TCPPUNCH_API __declspec(dllexport)
    #elif defined(TCPPUNCH_USE_SHARED)
        #define TCPPUNCH_API __declspec(dllimport)
    #else
        #define TCPPUNCH_API
    #endif
#else
    #if defined(__GNUC__) && __GNUC__ >= 4
        #define TCPPUNCH_API __attribute__((visibility("default")))
    #else
        #define TCPPUNCH_API
    #endif
#endif

#endif /* TCPPUNCH_EXPORT_H */
