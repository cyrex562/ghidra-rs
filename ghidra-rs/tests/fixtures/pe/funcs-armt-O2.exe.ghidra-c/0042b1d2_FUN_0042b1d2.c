
undefined4 FUN_0042b1d2(int param_1)

{
  int *_Memory;
  int *piVar1;
  
  if (DAT_00436068 != 0) {
    EnterCriticalSection((LPCRITICAL_SECTION)&DAT_00436050);
    if (DAT_004360a0 != (int *)0x0) {
      if (*DAT_004360a0 == param_1) {
        piVar1 = (int *)0x0;
        _Memory = DAT_004360a0;
      }
      else {
        _Memory = DAT_004360a0;
        do {
          piVar1 = _Memory;
          _Memory = (int *)piVar1[2];
          if (_Memory == (int *)0x0) goto LAB_0042b230;
        } while (*_Memory != param_1);
      }
      if (piVar1 == (int *)0x0) {
        DAT_004360a0 = (int *)_Memory[2];
      }
      else {
        piVar1[2] = _Memory[2];
      }
      free(_Memory);
    }
LAB_0042b230:
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_00436050);
  }
  return 0;
}

