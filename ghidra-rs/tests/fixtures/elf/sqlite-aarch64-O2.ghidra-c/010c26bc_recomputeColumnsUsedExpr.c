
undefined8 recomputeColumnsUsedExpr(long param_1,char *param_2)

{
  short sVar1;
  long lVar2;
  uint uVar3;
  ulong uVar4;
  long lVar5;
  
  if ((*param_2 == -0x5a) &&
     (lVar2 = *(long *)(param_1 + 0x28), *(int *)(lVar2 + 0x40) == *(int *)(param_2 + 0x2c))) {
    sVar1 = *(short *)(param_2 + 0x30);
    if (-1 < (long)sVar1) {
      lVar5 = *(long *)(param_2 + 0x40);
      if (((*(byte *)(lVar5 + 0x30) & 0x60) == 0) ||
         ((*(ushort *)(*(long *)(lVar5 + 8) + (long)sVar1 * 0x10 + 0xe) & 0x60) == 0)) {
        uVar3 = (uint)sVar1;
        if (0x3e < uVar3) {
          uVar3 = 0x3f;
        }
        uVar4 = 1L << ((ulong)uVar3 & 0x3f);
      }
      else {
        uVar4 = 0xffffffffffffffff;
        if (*(short *)(lVar5 + 0x36) < 0x40) {
          uVar4 = ~(-1L << ((long)*(short *)(lVar5 + 0x36) & 0x3fU));
        }
      }
      *(ulong *)(lVar2 + 0x58) = *(ulong *)(lVar2 + 0x58) | uVar4;
    }
  }
  return 0;
}

