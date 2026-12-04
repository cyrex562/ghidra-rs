
void FUN_14004b9e0(longlong param_1,longlong *param_2)

{
  void *pvVar1;
  longlong lVar2;
  ulonglong _NewSize;
  
  lVar2 = param_2[2];
  if ((ulonglong)param_2[3] < lVar2 + 0xbU) {
    _NewSize = param_2[3] * 2;
    if (_NewSize <= lVar2 + 0x3ebU) {
      _NewSize = lVar2 + 0x3ebU;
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
  *(undefined8 *)((longlong)pvVar1 + lVar2) = 0x726f74617265706f;
  *(undefined4 *)((longlong)pvVar1 + lVar2 + 7) = 0x20222272;
  param_2[2] = param_2[2] + 0xb;
  lVar2 = *(longlong *)(param_1 + 0x10);
  (**(code **)(*param_2 + 0x10))(param_2,lVar2);
  if ((*(byte *)(lVar2 + 9) & 0xc0) == 0x40) {
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x00014004ba85. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*param_2 + 0x18))(param_2,lVar2);
  return;
}

