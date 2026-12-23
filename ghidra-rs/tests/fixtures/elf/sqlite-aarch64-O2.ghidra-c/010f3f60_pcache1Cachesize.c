
void pcache1Cachesize(long *param_1,uint param_2)

{
  uint uVar1;
  int iVar2;
  long lVar3;
  
  if (*(int *)((long)param_1 + 0x1c) == 0) {
    return;
  }
  lVar3 = *param_1;
  uVar1 = (*(int *)((long)param_1 + 0x24) - *(int *)(lVar3 + 8)) + 0x7fff0000;
  if (uVar1 <= param_2) {
    param_2 = uVar1;
  }
  iVar2 = (param_2 - *(int *)((long)param_1 + 0x24)) + *(int *)(lVar3 + 8);
  *(int *)(lVar3 + 8) = iVar2;
  *(int *)(lVar3 + 0x10) = (iVar2 - *(int *)(lVar3 + 0xc)) + 10;
  *(uint *)((long)param_1 + 0x24) = param_2;
  *(uint *)(param_1 + 5) = (param_2 * 9) / 10;
  pcache1EnforceMaxPage();
  return;
}

