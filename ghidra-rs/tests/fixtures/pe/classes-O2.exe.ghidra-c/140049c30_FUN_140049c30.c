
void FUN_140049c30(longlong param_1,longlong *param_2)

{
  void *pvVar1;
  longlong lVar2;
  ulonglong uVar3;
  
  lVar2 = *(longlong *)(param_1 + 0x18);
  (**(code **)(*param_2 + 0x10))(param_2,lVar2);
  if ((*(byte *)(lVar2 + 9) & 0xc0) != 0x40) {
    (**(code **)(*param_2 + 0x18))(param_2,lVar2);
  }
  lVar2 = param_2[2];
  uVar3 = lVar2 + 1;
  if ((ulonglong)param_2[3] < uVar3) {
    uVar3 = param_2[3] * 2;
    if (uVar3 <= lVar2 + 0x3e1U) {
      uVar3 = lVar2 + 0x3e1U;
    }
    param_2[3] = uVar3;
    pvVar1 = realloc((void *)param_2[1],uVar3);
    param_2[1] = (longlong)pvVar1;
    if (pvVar1 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar2 = param_2[2];
    uVar3 = lVar2 + 1;
  }
  else {
    pvVar1 = (void *)param_2[1];
  }
  param_2[2] = uVar3;
  *(undefined1 *)((longlong)pvVar1 + lVar2) = 0x40;
  lVar2 = *(longlong *)(param_1 + 0x10);
  (**(code **)(*param_2 + 0x10))(param_2,lVar2);
  if ((*(byte *)(lVar2 + 9) & 0xc0) == 0x40) {
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x000140049cef. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*param_2 + 0x18))(param_2,lVar2);
  return;
}

