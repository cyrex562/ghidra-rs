
undefined8 FUN_14002a560(int param_1)

{
  int *piVar1;
  int *_Memory;
  
  if (DAT_140038208 != 0) {
    EnterCriticalSection((LPCRITICAL_SECTION)&DAT_1400381e0);
    if (DAT_140039250 != (int *)0x0) {
      if (*DAT_140039250 == param_1) {
        piVar1 = (int *)0x0;
        _Memory = DAT_140039250;
      }
      else {
        _Memory = DAT_140039250;
        do {
          piVar1 = _Memory;
          _Memory = *(int **)(piVar1 + 4);
          if (_Memory == (int *)0x0) goto LAB_14002a5d2;
        } while (*_Memory != param_1);
      }
      if (piVar1 == (int *)0x0) {
        DAT_140039250 = *(int **)(_Memory + 4);
      }
      else {
        *(int **)(piVar1 + 4) = *(int **)(_Memory + 4);
      }
      free(_Memory);
    }
LAB_14002a5d2:
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_1400381e0);
  }
  return 0;
}

