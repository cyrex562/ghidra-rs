
void sqlite3DefaultRowEst(long param_1)

{
  short *psVar1;
  ushort uVar2;
  short sVar3;
  uint uVar4;
  ulong uVar5;
  ulong uVar6;
  
  psVar1 = *(short **)(param_1 + 0x10);
  uVar2 = *(ushort *)(param_1 + 0x5e);
  sVar3 = *(short *)(*(long *)(param_1 + 0x18) + 0x3a);
  uVar4 = (uint)uVar2;
  if (4 < uVar4) {
    uVar4 = 5;
  }
  if (sVar3 < 99) {
    sVar3 = 99;
    *(undefined2 *)(*(long *)(param_1 + 0x18) + 0x3a) = 99;
  }
  if (*(long *)(param_1 + 0x48) != 0) {
    sVar3 = sVar3 + -10;
  }
  *psVar1 = sVar3;
  memcpyFast((____u8)(psVar1 + 1),sqlite3DefaultRowEst_aVal,((ulong)uVar4 & 0x7fff) << 1);
  uVar5 = (ulong)*(ushort *)(param_1 + 0x5e);
  if (uVar4 < *(ushort *)(param_1 + 0x5e)) {
    uVar4 = (uint)uVar2;
    if (4 < uVar4) {
      uVar4 = 5;
    }
    uVar6 = (ulong)uVar4;
    do {
      psVar1[uVar6 + 1] = 0x17;
      uVar6 = uVar6 + 1;
      uVar5 = (ulong)*(ushort *)(param_1 + 0x5e);
    } while (uVar6 < uVar5);
  }
  if (*(char *)(param_1 + 0x62) != '\0') {
    psVar1[uVar5] = 0;
  }
  return;
}

