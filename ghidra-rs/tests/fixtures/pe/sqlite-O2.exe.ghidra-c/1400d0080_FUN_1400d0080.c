
void FUN_1400d0080(longlong *param_1,uint param_2)

{
  longlong lVar1;
  int iVar2;
  uint uVar3;
  
  if (*(int *)((longlong)param_1 + 0x1c) == 0) {
    return;
  }
  lVar1 = *param_1;
  uVar3 = (*(int *)((longlong)param_1 + 0x24) - *(int *)(lVar1 + 8)) + 0x7fff0000;
  if (param_2 < uVar3) {
    uVar3 = param_2;
  }
  iVar2 = (uVar3 - *(int *)((longlong)param_1 + 0x24)) + *(int *)(lVar1 + 8);
  *(int *)(lVar1 + 8) = iVar2;
  *(int *)(lVar1 + 0x10) = (iVar2 - *(int *)(lVar1 + 0xc)) + 10;
  *(uint *)((longlong)param_1 + 0x24) = uVar3;
  *(uint *)(param_1 + 5) = (uVar3 * 9) / 10;
  FUN_1400d05f0(param_1);
  return;
}

