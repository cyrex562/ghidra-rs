
undefined8 FUN_140028870(int param_1)

{
  int *piVar1;
  int *_Memory;
  
  if (DAT_140037098 != 0) {
    EnterCriticalSection((LPCRITICAL_SECTION)&DAT_140037070);
    if (DAT_140038110 != (int *)0x0) {
      if (*DAT_140038110 == param_1) {
        piVar1 = (int *)0x0;
        _Memory = DAT_140038110;
      }
      else {
        _Memory = DAT_140038110;
        do {
          piVar1 = _Memory;
          _Memory = *(int **)(piVar1 + 4);
          if (_Memory == (int *)0x0) goto LAB_1400288e2;
        } while (*_Memory != param_1);
      }
      if (piVar1 == (int *)0x0) {
        DAT_140038110 = *(int **)(_Memory + 4);
      }
      else {
        *(int **)(piVar1 + 4) = *(int **)(_Memory + 4);
      }
      free(_Memory);
    }
LAB_1400288e2:
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_140037070);
  }
  return 0;
}

