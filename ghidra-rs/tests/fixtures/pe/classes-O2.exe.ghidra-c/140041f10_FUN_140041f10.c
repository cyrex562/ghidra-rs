
void FUN_140041f10(longlong param_1,longlong *param_2,uint param_3,byte param_4)

{
  void *pvVar1;
  longlong lVar2;
  ulonglong uVar3;
  
  if ((*(byte *)(param_1 + 9) & 0x3f) < (uint)param_4 + (param_3 & 0xff)) {
    (**(code **)(*param_2 + 0x10))(param_2,param_1);
    if ((*(byte *)(param_1 + 9) & 0xc0) != 0x40) {
                    /* WARNING: Could not recover jumptable at 0x000140041f65. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (**(code **)(*param_2 + 0x18))(param_2,param_1);
      return;
    }
  }
  else {
    if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
      *(int *)(param_2 + 5) = (int)param_2[5] + 1;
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
      if (pvVar1 == (void *)0x0) goto LAB_140042046;
      lVar2 = param_2[2];
      uVar3 = lVar2 + 1;
    }
    else {
      pvVar1 = (void *)param_2[1];
    }
    param_2[2] = uVar3;
    *(undefined1 *)((longlong)pvVar1 + lVar2) = 0x28;
    (**(code **)(*param_2 + 0x10))(param_2,param_1);
    if ((*(byte *)(param_1 + 9) & 0xc0) != 0x40) {
      (**(code **)(*param_2 + 0x18))(param_2,param_1);
    }
    if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
      *(int *)(param_2 + 5) = (int)param_2[5] + -1;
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
LAB_140042046:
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
    *(undefined1 *)((longlong)pvVar1 + lVar2) = 0x29;
  }
  return;
}

