
void recomputeColumnsNotIndexed(long param_1)

{
  ulong uVar1;
  ulong uVar2;
  ushort *puVar3;
  ulong uVar4;
  
  uVar2 = (ulong)*(ushort *)(param_1 + 0x60);
  if (uVar2 == 0) {
    *(undefined8 *)(param_1 + 0x68) = 0xffffffffffffffff;
    return;
  }
  uVar1 = 0;
  puVar3 = (ushort *)(*(long *)(param_1 + 8) + uVar2 * 2);
  uVar2 = uVar2 + 1;
  do {
    puVar3 = puVar3 + -1;
    uVar4 = (ulong)(short)*puVar3;
    if (((-1 < (long)uVar4) && (*puVar3 < 0x3f)) &&
       ((*(ushort *)(*(long *)(*(long *)(param_1 + 0x18) + 8) + uVar4 * 0x10 + 0xe) >> 5 & 1) == 0))
    {
      uVar1 = 1L << (uVar4 & 0x3f) | uVar1;
    }
    uVar2 = uVar2 - 1;
  } while (1 < uVar2);
  *(ulong *)(param_1 + 0x68) = ~uVar1;
  return;
}

