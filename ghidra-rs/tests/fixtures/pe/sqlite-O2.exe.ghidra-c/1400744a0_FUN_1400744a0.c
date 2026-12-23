
void FUN_1400744a0(longlong *param_1,undefined4 param_2,longlong *param_3)

{
  longlong lVar1;
  int iVar2;
  longlong lVar3;
  
  iVar2 = (int)param_1[0x13];
  if (iVar2 < *(int *)((longlong)param_1 + 0x9c)) {
    lVar3 = (longlong)iVar2;
    *(int *)(param_1 + 0x13) = iVar2 + 1;
    lVar1 = param_1[0x12];
    *(undefined8 *)(lVar1 + lVar3 * 0x18) = 0x74;
    *(undefined4 *)(lVar1 + 8 + lVar3 * 0x18) = param_2;
    *(undefined4 *)(lVar1 + 0xc + lVar3 * 0x18) = 0;
    *(undefined8 *)(lVar1 + 0x10 + lVar3 * 0x18) = 0;
  }
  else {
    iVar2 = FUN_1400535b0((longlong)param_1,0x74,0,param_2,0);
  }
  if (*(char *)(*param_1 + 99) != '\0') {
    return;
  }
  if (iVar2 < 0) {
    iVar2 = (int)param_1[0x13] + -1;
  }
  FUN_1400537b0(param_1,(longlong)iVar2 * 0x18 + param_1[0x12],param_3,0);
  return;
}

