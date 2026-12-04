
void FUN_14004db90(longlong param_1,longlong *param_2)

{
  void *pvVar1;
  longlong lVar2;
  ulonglong uVar3;
  
  lVar2 = param_2[2];
  if ((ulonglong)param_2[3] < lVar2 + 0xdU) {
    uVar3 = param_2[3] * 2;
    if (uVar3 <= lVar2 + 0x3edU) {
      uVar3 = lVar2 + 0x3edU;
    }
    param_2[3] = uVar3;
    pvVar1 = realloc((void *)param_2[1],uVar3);
    param_2[1] = (longlong)pvVar1;
    if (pvVar1 == (void *)0x0) goto LAB_14004dc83;
    lVar2 = param_2[2];
  }
  else {
    pvVar1 = (void *)param_2[1];
  }
  *(undefined8 *)((longlong)pvVar1 + lVar2 + 5) = 0x5b726f7463657620;
  *(undefined8 *)((longlong)pvVar1 + lVar2) = 0x6576206c65786970;
  param_2[2] = param_2[2] + 0xd;
  lVar2 = *(longlong *)(param_1 + 0x10);
  (**(code **)(*param_2 + 0x10))(param_2,lVar2);
  if ((*(byte *)(lVar2 + 9) & 0xc0) != 0x40) {
    (**(code **)(*param_2 + 0x18))(param_2,lVar2);
  }
  lVar2 = param_2[2];
  if ((ulonglong)param_2[3] < lVar2 + 1U) {
    uVar3 = param_2[3] * 2;
    if (uVar3 <= lVar2 + 0x3e1U) {
      uVar3 = lVar2 + 0x3e1U;
    }
    param_2[3] = uVar3;
    pvVar1 = realloc((void *)param_2[1],uVar3);
    param_2[1] = (longlong)pvVar1;
    if (pvVar1 == (void *)0x0) {
LAB_14004dc83:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar2 = param_2[2];
  }
  else {
    pvVar1 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar1 + lVar2) = 0x5d;
  param_2[2] = param_2[2] + 1;
  return;
}

