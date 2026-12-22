
void estimateIndexWidth(long param_1)

{
  short *psVar1;
  undefined2 uVar2;
  short *psVar3;
  uint uVar4;
  short *psVar5;
  int iVar6;
  
  if (*(ushort *)(param_1 + 0x60) == 0) {
    uVar2 = sqlite3LogEst(0);
    *(undefined2 *)(param_1 + 0x5c) = uVar2;
    return;
  }
  iVar6 = 0;
  psVar1 = *(short **)(param_1 + 8) + 1;
  psVar3 = *(short **)(param_1 + 8);
  psVar5 = psVar1;
  while( true ) {
    uVar4 = 1;
    if (-1 < *psVar3) {
      uVar4 = (uint)*(byte *)(*(long *)(*(long *)(param_1 + 0x18) + 8) + 10 + (long)*psVar3 * 0x10);
    }
    iVar6 = iVar6 + uVar4;
    if (psVar1 + (*(ushort *)(param_1 + 0x60) - 1) == psVar5) break;
    psVar3 = psVar5;
    psVar5 = psVar5 + 1;
  }
  uVar2 = sqlite3LogEst(iVar6 * 4);
  *(undefined2 *)(param_1 + 0x5c) = uVar2;
  return;
}

