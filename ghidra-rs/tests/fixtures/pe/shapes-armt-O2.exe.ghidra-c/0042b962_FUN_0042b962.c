
undefined4 FUN_0042b962(int param_1)

{
  int *_Memory;
  int *piVar1;
  
  if (DAT_004370c0 != 0) {
    EnterCriticalSection((LPCRITICAL_SECTION)&DAT_004370a8);
    if (DAT_004370f8 != (int *)0x0) {
      if (*DAT_004370f8 == param_1) {
        piVar1 = (int *)0x0;
        _Memory = DAT_004370f8;
      }
      else {
        _Memory = DAT_004370f8;
        do {
          piVar1 = _Memory;
          _Memory = (int *)piVar1[2];
          if (_Memory == (int *)0x0) goto LAB_0042b9c0;
        } while (*_Memory != param_1);
      }
      if (piVar1 == (int *)0x0) {
        DAT_004370f8 = (int *)_Memory[2];
      }
      else {
        piVar1[2] = _Memory[2];
      }
      free(_Memory);
    }
LAB_0042b9c0:
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_004370a8);
  }
  return 0;
}

