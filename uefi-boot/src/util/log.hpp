#pragma once
extern "C" {
#include <Library/UefiLib.h>
}

// release: strip all log strings from the binary
#ifdef HV_DEBUG_LOG
#define LOG(fmt, ...) Print((CHAR16*)fmt L"\r\n" __VA_OPT__(,) __VA_ARGS__)
#else
#define LOG(fmt, ...) ((void)0)
#endif
