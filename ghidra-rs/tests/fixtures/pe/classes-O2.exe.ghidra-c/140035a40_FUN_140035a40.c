
undefined8 FUN_140035a40(int param_1)

{
  int *piVar1;
  int *_Memory;
  
  if (DAT_14006f4b8 != 0) {
    EnterCriticalSection((LPCRITICAL_SECTION)&DAT_14006f490);
    if (DAT_1400705c8 != (int *)0x0) {
      if (*DAT_1400705c8 == param_1) {
        piVar1 = (int *)0x0;
        _Memory = DAT_1400705c8;
      }
      else {
        _Memory = DAT_1400705c8;
        do {
          piVar1 = _Memory;
          _Memory = *(int **)(piVar1 + 4);
          if (_Memory == (int *)0x0) goto LAB_140035ab2;
        } while (*_Memory != param_1);
      }
      if (piVar1 == (int *)0x0) {
        DAT_1400705c8 = *(int **)(_Memory + 4);
      }
      else {
        *(int **)(piVar1 + 4) = *(int **)(_Memory + 4);
      }
      free(_Memory);
    }
LAB_140035ab2:
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_14006f490);
  }
  return 0;
}

