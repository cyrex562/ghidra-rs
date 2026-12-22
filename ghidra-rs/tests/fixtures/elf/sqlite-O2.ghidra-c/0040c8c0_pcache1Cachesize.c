
void pcache1Cachesize(long *param_1,uint param_2)

{
  long lVar1;
  uint uVar2;
  int iVar3;
  
  if (*(int *)((long)param_1 + 0x1c) == 0) {
    return;
  }
  lVar1 = *param_1;
  uVar2 = (*(int *)((long)param_1 + 0x24) + 0x7fff0000) - *(int *)(lVar1 + 8);
  if (param_2 < uVar2) {
    uVar2 = param_2;
  }
  iVar3 = (*(int *)(lVar1 + 8) - *(int *)((long)param_1 + 0x24)) + uVar2;
  *(int *)(lVar1 + 8) = iVar3;
  *(int *)(lVar1 + 0x10) = (iVar3 - *(int *)(lVar1 + 0xc)) + 10;
  *(uint *)((long)param_1 + 0x24) = uVar2;
  *(uint *)(param_1 + 5) = (uVar2 * 9) / 10;
  pcache1EnforceMaxPage();
  return;
}

