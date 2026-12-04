
void FUN_14003b950(longlong param_1,longlong *param_2)

{
  ulonglong uVar1;
  undefined8 *puVar2;
  ulonglong uVar3;
  void *pvVar4;
  longlong lVar5;
  ulonglong _NewSize;
  
  uVar1 = *(ulonglong *)(param_1 + 0x18);
  if (uVar1 != 0) {
    puVar2 = *(undefined8 **)(param_1 + 0x10);
    lVar5 = param_2[2];
    if ((ulonglong)param_2[3] < lVar5 + uVar1) {
      uVar3 = lVar5 + uVar1 + 0x3e0;
      _NewSize = param_2[3] * 2;
      if (_NewSize <= uVar3) {
        _NewSize = uVar3;
      }
      param_2[3] = _NewSize;
      pvVar4 = realloc((void *)param_2[1],_NewSize);
      param_2[1] = (longlong)pvVar4;
      if (pvVar4 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
        abort();
      }
      lVar5 = param_2[2];
    }
    else {
      pvVar4 = (void *)param_2[1];
    }
    FUN_140010230((undefined8 *)(lVar5 + (longlong)pvVar4),puVar2,uVar1);
    param_2[2] = param_2[2] + uVar1;
  }
  lVar5 = *(longlong *)(param_1 + 0x20);
  (**(code **)(*param_2 + 0x10))(param_2,lVar5);
  if ((*(byte *)(lVar5 + 9) & 0xc0) == 0x40) {
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x00014003ba01. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*param_2 + 0x18))(param_2,lVar5);
  return;
}

