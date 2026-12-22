
void recomputeColumnsNotIndexed(long param_1)

{
  ushort uVar1;
  short sVar2;
  long lVar3;
  ulong uVar4;
  
  uVar1 = *(ushort *)(param_1 + 0x60);
  if (uVar1 == 0) {
    *(undefined8 *)(param_1 + 0x68) = 0xffffffffffffffff;
    return;
  }
  lVar3 = *(long *)(param_1 + 8) + (ulong)uVar1 * 2;
  uVar4 = 0;
  do {
    sVar2 = *(short *)(lVar3 + -2);
    if (((-1 < sVar2) &&
        ((*(byte *)((long)sVar2 * 0x10 + *(long *)(*(long *)(param_1 + 0x18) + 8) + 0xe) & 0x20) ==
         0)) && (sVar2 < 0x3f)) {
      uVar4 = uVar4 | 1L << ((long)sVar2 & 0x3fU);
    }
    lVar3 = lVar3 + -2;
  } while (lVar3 != *(long *)(param_1 + 8) + -2 + (ulong)uVar1 * 2 + (ulong)(uVar1 - 1) * -2);
  *(ulong *)(param_1 + 0x68) = ~uVar4;
  return;
}

