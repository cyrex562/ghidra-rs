
ulong whereLoopCheaperProperSubset(long param_1,long param_2)

{
  long lVar1;
  ushort uVar2;
  ushort uVar3;
  long lVar4;
  long lVar5;
  ulong uVar6;
  long lVar7;
  long lVar8;
  
  uVar2 = *(ushort *)(param_1 + 0x2c);
  uVar3 = *(ushort *)(param_2 + 0x2c);
  if (((int)((uint)uVar2 - (uint)*(ushort *)(param_1 + 0x2e)) <
       (int)((uint)uVar3 - (uint)*(ushort *)(param_2 + 0x2e))) &&
     (((*(short *)(param_1 + 0x14) <= *(short *)(param_2 + 0x14) ||
       (*(short *)(param_1 + 0x16) <= *(short *)(param_2 + 0x16))) &&
      (*(ushort *)(param_2 + 0x2e) <= *(ushort *)(param_1 + 0x2e))))) {
    if (uVar2 != 0) {
      lVar8 = (ulong)uVar2 * 8 + *(long *)(param_1 + 0x38);
      lVar1 = (ulong)uVar3 * 8;
      lVar5 = (ulong)uVar2 * 8 + -8 + *(long *)(param_1 + 0x38) + (ulong)(uVar2 - 1) * -8;
      do {
        lVar4 = *(long *)(lVar8 + -8);
        if (lVar4 != 0) {
          if (uVar3 == 0) {
            return (ulong)uVar3;
          }
          lVar7 = lVar8;
          do {
            lVar8 = lVar1 + *(long *)(param_2 + 0x38);
            while (*(long *)(lVar8 + -8) != lVar4) {
              lVar8 = lVar8 + -8;
              if (lVar8 == lVar1 + -8 + *(long *)(param_2 + 0x38) + (ulong)(uVar3 - 1) * -8)
              goto LAB_00405188;
            }
            lVar8 = lVar7 + -8;
            if (lVar8 == lVar5) goto LAB_0040516a;
            lVar4 = *(long *)(lVar7 + -0x10);
            lVar7 = lVar8;
          } while (lVar4 != 0);
        }
        lVar8 = lVar8 + -8;
      } while (lVar8 != lVar5);
    }
LAB_0040516a:
    uVar6 = 1;
    if ((*(byte *)(param_1 + 0x28) & 0x40) != 0) {
      uVar6 = (ulong)(*(byte *)(param_2 + 0x28) >> 6 & 1);
    }
  }
  else {
LAB_00405188:
    uVar6 = 0;
  }
  return uVar6;
}

