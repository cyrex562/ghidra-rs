
void estimateIndexWidth(long param_1)

{
  bool bVar1;
  short sVar2;
  ushort uVar3;
  ulong uVar4;
  ulong uVar5;
  short *psVar6;
  int iVar7;
  uint uVar8;
  
  uVar3 = *(ushort *)(param_1 + 0x60);
  uVar4 = (ulong)uVar3;
  if (uVar4 != 0) {
    iVar7 = 0;
    psVar6 = *(short **)(param_1 + 8);
    do {
      if ((long)*psVar6 < 0) {
        uVar8 = 1;
      }
      else {
        uVar8 = (uint)*(byte *)(*(long *)(*(long *)(param_1 + 0x18) + 8) + (long)*psVar6 * 0x10 + 10
                               );
      }
      uVar4 = uVar4 - 1;
      iVar7 = uVar8 + iVar7;
      psVar6 = psVar6 + 1;
    } while (uVar4 != 0);
    uVar8 = iVar7 * 4;
    uVar4 = (ulong)uVar8;
    if (uVar8 < 8) {
      if (uVar8 == 0) {
        *(undefined2 *)(param_1 + 0x5c) = 0;
        return;
      }
      uVar4 = 0;
      sVar2 = 0x1e;
    }
    else {
      sVar2 = 0x28;
      uVar5 = uVar4;
      if (0xff < uVar8) {
        do {
          uVar4 = uVar5 >> 4;
          sVar2 = sVar2 + 0x28;
          bVar1 = 0xfff < uVar5;
          uVar5 = uVar4;
        } while (bVar1);
      }
      uVar5 = uVar4;
      if (0xf < uVar4) {
        do {
          uVar4 = uVar5 >> 1;
          sVar2 = sVar2 + 10;
          bVar1 = 0x1f < uVar5;
          uVar5 = uVar4;
        } while (bVar1);
      }
    }
    uVar3 = (sVar2 + *(short *)("0123456789:;<=>?`abcdefghijklmno" + (uVar4 & 7) * 2 + 0x20)) - 10;
  }
  *(ushort *)(param_1 + 0x5c) = uVar3;
  return;
}

