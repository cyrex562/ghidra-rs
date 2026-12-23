
void pcache1Unpin(long *param_1,long param_2,int param_3)

{
  long *plVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  long lVar5;
  long *plVar6;
  long lVar7;
  
  if ((param_3 == 0) && (lVar5 = *param_1, *(uint *)(lVar5 + 0x14) <= *(uint *)(lVar5 + 8))) {
    iVar3 = *(int *)((long)param_1 + 0x34);
    *(long *)(param_2 + 0x30) = lVar5 + 0x18;
    lVar7 = *(long *)(lVar5 + 0x40);
    *(long *)(param_2 + 0x28) = lVar7;
    *(long *)(lVar7 + 0x30) = param_2;
    *(long *)(lVar5 + 0x40) = param_2;
    *(int *)((long)param_1 + 0x34) = iVar3 + 1;
    return;
  }
  lVar5 = *(long *)(param_2 + 0x20);
  uVar2 = *(uint *)(lVar5 + 0x3c);
  uVar4 = 0;
  if (uVar2 != 0) {
    uVar4 = *(uint *)(param_2 + 0x10) / uVar2;
  }
  plVar1 = (long *)(*(long *)(lVar5 + 0x40) + (ulong)(*(uint *)(param_2 + 0x10) - uVar4 * uVar2) * 8
                   );
  do {
    plVar6 = plVar1;
    lVar7 = *plVar6;
    plVar1 = (long *)(lVar7 + 0x18);
  } while (lVar7 != param_2);
  iVar3 = *(int *)(lVar5 + 0x38);
  *plVar6 = *plVar1;
  *(int *)(lVar5 + 0x38) = iVar3 + -1;
  pcache1FreePage(param_2);
  return;
}

