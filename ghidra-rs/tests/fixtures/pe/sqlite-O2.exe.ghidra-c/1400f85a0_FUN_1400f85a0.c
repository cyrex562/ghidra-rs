
undefined8 FUN_1400f85a0(int param_1)

{
  int *piVar1;
  int *_Memory;
  
  if (DAT_14011ecc8 != 0) {
    EnterCriticalSection((LPCRITICAL_SECTION)&DAT_14011eca0);
    if (DAT_14011fd10 != (int *)0x0) {
      if (*DAT_14011fd10 == param_1) {
        piVar1 = (int *)0x0;
        _Memory = DAT_14011fd10;
      }
      else {
        _Memory = DAT_14011fd10;
        do {
          piVar1 = _Memory;
          _Memory = *(int **)(piVar1 + 4);
          if (_Memory == (int *)0x0) goto LAB_1400f8612;
        } while (*_Memory != param_1);
      }
      if (piVar1 == (int *)0x0) {
        DAT_14011fd10 = *(int **)(_Memory + 4);
      }
      else {
        *(int **)(piVar1 + 4) = *(int **)(_Memory + 4);
      }
      free(_Memory);
    }
LAB_1400f8612:
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_14011eca0);
  }
  return 0;
}

