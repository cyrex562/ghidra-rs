
void pcache1Rekey(long param_1,long param_2,uint param_3,uint param_4)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  long *plVar4;
  long lVar5;
  long *plVar6;
  long lVar7;
  
  uVar1 = *(uint *)(param_1 + 0x3c);
  uVar3 = 0;
  if (uVar1 != 0) {
    uVar3 = param_3 / uVar1;
  }
  lVar5 = *(long *)(param_1 + 0x40);
  plVar4 = (long *)(lVar5 + (ulong)(param_3 - uVar3 * uVar1) * 8);
  do {
    plVar6 = plVar4;
    lVar7 = *plVar6;
    plVar4 = (long *)(lVar7 + 0x18);
  } while (lVar7 != param_2);
  uVar3 = 0;
  if (uVar1 != 0) {
    uVar3 = param_4 / uVar1;
  }
  *(uint *)(param_2 + 0x10) = param_4;
  *plVar6 = *(long *)(param_2 + 0x18);
  uVar2 = *(uint *)(param_1 + 0x2c);
  uVar1 = param_4 - uVar3 * uVar1;
  *(undefined8 *)(param_2 + 0x18) = *(undefined8 *)(lVar5 + (ulong)uVar1 * 8);
  *(long *)(lVar5 + (ulong)uVar1 * 8) = param_2;
  if (uVar2 < param_4) {
    *(uint *)(param_1 + 0x2c) = param_4;
  }
  return;
}

