
void FUN_14004a650(longlong param_1,longlong *param_2)

{
  void *pvVar1;
  longlong lVar2;
  ulonglong uVar3;
  
  lVar2 = param_2[2];
  if ((ulonglong)param_2[3] < lVar2 + 0xcU) {
    uVar3 = param_2[3] * 2;
    if (uVar3 <= lVar2 + 0x3ecU) {
      uVar3 = lVar2 + 0x3ecU;
    }
    param_2[3] = uVar3;
    pvVar1 = realloc((void *)param_2[1],uVar3);
    param_2[1] = (longlong)pvVar1;
    if (pvVar1 == (void *)0x0) goto LAB_14004a729;
    lVar2 = param_2[2];
  }
  else {
    pvVar1 = (void *)param_2[1];
  }
  *(undefined8 *)((longlong)pvVar1 + lVar2) = 0x656c62616e655b20;
  *(undefined4 *)((longlong)pvVar1 + lVar2 + 8) = 0x3a66695f;
  param_2[2] = param_2[2] + 0xc;
  FUN_1400427d0((longlong *)(param_1 + 0x10),param_2,lVar2);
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
LAB_14004a729:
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
  *(undefined1 *)((longlong)pvVar1 + lVar2) = 0x5d;
  return;
}

