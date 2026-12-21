
undefined8 FUN_1800290c0(int param_1)

{
  int *piVar1;
  int *_Memory;
  
  if (DAT_1800370d0 != 0) {
    EnterCriticalSection((LPCRITICAL_SECTION)&DAT_1800370a8);
    if (DAT_180038148 != (int *)0x0) {
      if (*DAT_180038148 == param_1) {
        piVar1 = (int *)0x0;
        _Memory = DAT_180038148;
      }
      else {
        _Memory = DAT_180038148;
        do {
          piVar1 = _Memory;
          _Memory = *(int **)(piVar1 + 4);
          if (_Memory == (int *)0x0) goto LAB_180029132;
        } while (*_Memory != param_1);
      }
      if (piVar1 == (int *)0x0) {
        DAT_180038148 = *(int **)(_Memory + 4);
      }
      else {
        *(int **)(piVar1 + 4) = *(int **)(_Memory + 4);
      }
      free(_Memory);
    }
LAB_180029132:
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_1800370a8);
  }
  return 0;
}

