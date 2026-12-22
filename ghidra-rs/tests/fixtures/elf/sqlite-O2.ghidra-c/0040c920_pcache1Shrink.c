
void pcache1Shrink(long *param_1)

{
  undefined4 uVar1;
  long lVar2;
  
  if (*(int *)((long)param_1 + 0x1c) == 0) {
    return;
  }
  lVar2 = *param_1;
  uVar1 = *(undefined4 *)(lVar2 + 8);
  *(undefined4 *)(lVar2 + 8) = 0;
  pcache1EnforceMaxPage();
  *(undefined4 *)(lVar2 + 8) = uVar1;
  return;
}

