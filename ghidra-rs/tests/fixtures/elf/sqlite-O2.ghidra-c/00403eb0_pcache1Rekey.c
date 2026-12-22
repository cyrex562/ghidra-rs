
void pcache1Rekey(long param_1,long param_2,uint param_3,uint param_4)

{
  uint uVar1;
  long lVar2;
  long lVar3;
  long *plVar4;
  long lVar5;
  
  uVar1 = *(uint *)(param_1 + 0x3c);
  lVar2 = *(long *)(param_1 + 0x40);
  plVar4 = (long *)(lVar2 + ((ulong)param_3 % (ulong)uVar1) * 8);
  lVar3 = *plVar4;
  if (param_2 != *plVar4) {
    do {
      lVar5 = lVar3;
      lVar3 = *(long *)(lVar5 + 0x18);
    } while (lVar3 != param_2);
    plVar4 = (long *)(lVar5 + 0x18);
  }
  *plVar4 = *(long *)(param_2 + 0x18);
  *(uint *)(param_2 + 0x10) = param_4;
  plVar4 = (long *)(lVar2 + ((ulong)param_4 % (ulong)uVar1) * 8);
  *(long *)(param_2 + 0x18) = *plVar4;
  *plVar4 = param_2;
  if (*(uint *)(param_1 + 0x2c) < param_4) {
    *(uint *)(param_1 + 0x2c) = param_4;
  }
  return;
}

