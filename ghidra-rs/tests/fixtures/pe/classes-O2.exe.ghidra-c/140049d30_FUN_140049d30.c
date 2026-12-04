
void FUN_140049d30(longlong param_1,longlong *param_2)

{
  void *pvVar1;
  longlong lVar2;
  ulonglong _NewSize;
  
  lVar2 = *(longlong *)(param_1 + 0x10);
  (**(code **)(*param_2 + 0x10))(param_2,lVar2);
  if ((*(byte *)(lVar2 + 9) & 0xc0) != 0x40) {
    (**(code **)(*param_2 + 0x18))(param_2,lVar2);
  }
  lVar2 = param_2[2];
  if ((ulonglong)param_2[3] < lVar2 + 9U) {
    _NewSize = param_2[3] * 2;
    if (_NewSize <= lVar2 + 0x3e9U) {
      _NewSize = lVar2 + 0x3e9U;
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
  *(undefined8 *)((longlong)pvVar1 + lVar2) = 0x646e656972663a3a;
  *(undefined1 *)((longlong)pvVar1 + lVar2 + 8) = 0x20;
  param_2[2] = param_2[2] + 9;
  lVar2 = *(longlong *)(param_1 + 0x18);
  (**(code **)(*param_2 + 0x10))(param_2,lVar2);
  if ((*(byte *)(lVar2 + 9) & 0xc0) == 0x40) {
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x000140049dfb. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*param_2 + 0x18))(param_2,lVar2);
  return;
}

