
void FUN_140048e40(longlong param_1,longlong *param_2)

{
  void *pvVar1;
  longlong lVar2;
  ulonglong _NewSize;
  
  lVar2 = param_2[2];
  if ((ulonglong)param_2[3] < lVar2 + 1U) {
    _NewSize = param_2[3] * 2;
    if (_NewSize <= lVar2 + 0x3e1U) {
      _NewSize = lVar2 + 0x3e1U;
    }
    param_2[3] = _NewSize;
    pvVar1 = realloc((void *)param_2[1],_NewSize);
    param_2[1] = (longlong)pvVar1;
    if (pvVar1 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar2 = param_2[2];
  }
  else {
    pvVar1 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar1 + lVar2) = 0x7e;
  param_2[2] = param_2[2] + 1;
                    /* WARNING: Could not recover jumptable at 0x000140048eb2. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*param_2 + 0x10))(param_2,*(undefined8 *)(param_1 + 0x10));
  return;
}

