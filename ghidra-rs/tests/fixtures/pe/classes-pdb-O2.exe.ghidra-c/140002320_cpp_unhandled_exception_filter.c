
long __cdecl cpp_unhandled_exception_filter(_EXCEPTION_POINTERS *param_1)

{
  long lVar1;
  
  if (((param_1->ExceptionRecord->ExceptionCode & 0x20ffffff) != 0x20474343) ||
     (lVar1 = -1, (param_1->ExceptionRecord->ExceptionFlags & 1) != 0)) {
    lVar1 = 0;
  }
  return lVar1;
}

