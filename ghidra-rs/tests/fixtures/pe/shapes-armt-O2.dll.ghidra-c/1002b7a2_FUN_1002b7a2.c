
undefined4 FUN_1002b7a2(int param_1)

{
  int *_Memory;
  int *piVar1;
  
  if (DAT_100360ac != 0) {
    EnterCriticalSection((LPCRITICAL_SECTION)&DAT_10036094);
    if (DAT_100360d4 != (int *)0x0) {
      if (*DAT_100360d4 == param_1) {
        piVar1 = (int *)0x0;
        _Memory = DAT_100360d4;
      }
      else {
        _Memory = DAT_100360d4;
        do {
          piVar1 = _Memory;
          _Memory = (int *)piVar1[2];
          if (_Memory == (int *)0x0) goto LAB_1002b800;
        } while (*_Memory != param_1);
      }
      if (piVar1 == (int *)0x0) {
        DAT_100360d4 = (int *)_Memory[2];
      }
      else {
        piVar1[2] = _Memory[2];
      }
      free(_Memory);
    }
LAB_1002b800:
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_10036094);
  }
  return 0;
}

