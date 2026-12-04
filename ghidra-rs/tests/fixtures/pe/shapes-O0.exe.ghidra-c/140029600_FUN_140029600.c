
undefined8 FUN_140029600(int param_1)

{
  int *piVar1;
  int *_Memory;
  
  if (DAT_1400370f0 != 0) {
    EnterCriticalSection((LPCRITICAL_SECTION)&DAT_1400370c8);
    if (DAT_140038150 != (int *)0x0) {
      if (*DAT_140038150 == param_1) {
        piVar1 = (int *)0x0;
        _Memory = DAT_140038150;
      }
      else {
        _Memory = DAT_140038150;
        do {
          piVar1 = _Memory;
          _Memory = *(int **)(piVar1 + 4);
          if (_Memory == (int *)0x0) goto LAB_140029672;
        } while (*_Memory != param_1);
      }
      if (piVar1 == (int *)0x0) {
        DAT_140038150 = *(int **)(_Memory + 4);
      }
      else {
        *(int **)(piVar1 + 4) = *(int **)(_Memory + 4);
      }
      free(_Memory);
    }
LAB_140029672:
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_1400370c8);
  }
  return 0;
}

