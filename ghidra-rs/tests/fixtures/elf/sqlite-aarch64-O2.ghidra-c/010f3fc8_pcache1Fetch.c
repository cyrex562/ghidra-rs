
long pcache1Fetch(long param_1,uint param_2,int param_3)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  
  uVar1 = *(uint *)(param_1 + 0x3c);
  uVar3 = 0;
  if (uVar1 != 0) {
    uVar3 = param_2 / uVar1;
  }
  for (lVar4 = *(long *)(*(long *)(param_1 + 0x40) + (ulong)(param_2 - uVar3 * uVar1) * 8);
      lVar4 != 0; lVar4 = *(long *)(lVar4 + 0x18)) {
    if (*(uint *)(lVar4 + 0x10) == param_2) {
      lVar5 = *(long *)(lVar4 + 0x28);
      if (lVar5 != 0) {
        lVar7 = *(long *)(lVar4 + 0x20);
        lVar6 = *(long *)(lVar4 + 0x30);
        iVar2 = *(int *)(lVar7 + 0x34);
        *(long *)(lVar6 + 0x28) = lVar5;
        *(long *)(lVar5 + 0x30) = lVar6;
        *(undefined8 *)(lVar4 + 0x28) = 0;
        *(int *)(lVar7 + 0x34) = iVar2 + -1;
      }
      return lVar4;
    }
  }
  if (param_3 == 0) {
    return 0;
  }
  lVar4 = pcache1FetchStage2(param_1);
  return lVar4;
}

