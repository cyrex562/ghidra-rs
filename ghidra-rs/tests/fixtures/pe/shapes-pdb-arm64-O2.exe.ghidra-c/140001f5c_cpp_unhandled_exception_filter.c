
long cpp_unhandled_exception_filter(_EXCEPTION_POINTERS *param_1)

{
  if (((param_1->ExceptionRecord->ExceptionCode & 0x20ffffff) == 0x20474343) &&
     ((param_1->ExceptionRecord->ExceptionFlags & 1) == 0)) {
    return -1;
  }
  return 0;
}

