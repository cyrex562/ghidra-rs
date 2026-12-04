
void FUN_14003e480(longlong param_1,longlong *param_2)

{
  void *pvVar1;
  longlong lVar2;
  ulonglong uVar3;
  
  lVar2 = param_2[2];
  if ((ulonglong)param_2[3] < lVar2 + 0x18U) {
    uVar3 = param_2[3] * 2;
    if (uVar3 <= lVar2 + 0x3f8U) {
      uVar3 = lVar2 + 0x3f8U;
    }
    param_2[3] = uVar3;
    pvVar1 = realloc((void *)param_2[1],uVar3);
    param_2[1] = (longlong)pvVar1;
    if (pvVar1 == (void *)0x0) goto LAB_14003e5a7;
    lVar2 = param_2[2];
  }
  else {
    pvVar1 = (void *)param_2[1];
  }
  builtin_strncpy((char *)((longlong)pvVar1 + lVar2),"construction vta",0x10);
  *(undefined8 *)((longlong)pvVar1 + lVar2 + 0x10) = 0x20726f6620656c62;
  param_2[2] = param_2[2] + 0x18;
  lVar2 = *(longlong *)(param_1 + 0x10);
  (**(code **)(*param_2 + 0x10))(param_2,lVar2);
  if ((*(byte *)(lVar2 + 9) & 0xc0) != 0x40) {
    (**(code **)(*param_2 + 0x18))(param_2,lVar2);
  }
  lVar2 = param_2[2];
  if ((ulonglong)param_2[3] < lVar2 + 4U) {
    uVar3 = param_2[3] * 2;
    if (uVar3 <= lVar2 + 0x3e4U) {
      uVar3 = lVar2 + 0x3e4U;
    }
    param_2[3] = uVar3;
    pvVar1 = realloc((void *)param_2[1],uVar3);
    param_2[1] = (longlong)pvVar1;
    if (pvVar1 == (void *)0x0) {
LAB_14003e5a7:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar2 = param_2[2];
  }
  else {
    pvVar1 = (void *)param_2[1];
  }
  *(undefined4 *)((longlong)pvVar1 + lVar2) = 0x2d6e692d;
  param_2[2] = param_2[2] + 4;
  lVar2 = *(longlong *)(param_1 + 0x18);
  (**(code **)(*param_2 + 0x10))(param_2,lVar2);
  if ((*(byte *)(lVar2 + 9) & 0xc0) == 0x40) {
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x00014003e5a4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*param_2 + 0x18))(param_2,lVar2);
  return;
}

