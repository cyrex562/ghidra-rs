
uint main(int param_1)

{
  ulong uVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  long lVar6;
  uint uVar7;
  long lVar8;
  long lVar9;
  
  uVar7 = 0;
  if (-0x14 < param_1) {
    lVar6 = (ulong)(param_1 + 0x13U & ~((int)(param_1 + 0x13U) >> 0x1f)) + 1;
    uVar1 = 0;
    uVar7 = 0;
    do {
      iVar5 = (int)uVar1;
      lVar8 = (long)iVar5;
      lVar9 = (long)(int)(iVar5 - ((int)((uVar1 & 0xffffffff) / 9) +
                                  ((uint)(((uVar1 & 0xffffffff) * 0x38e38e39 >> 0x20) << 2) &
                                  0xfffffff8)));
      iVar2 = func_0x01035e40(lVar9,lVar8);
      iVar3 = func_0x01035e58(lVar8 + ((uVar1 & 0xffffffff) / 0x14) * -0x14 & 0xffffffff,lVar8);
      iVar4 = func_0x01035e70(lVar9,lVar8);
      iVar5 = func_0x01035e88((long)(iVar5 + (int)((uVar1 & 0xffffffff) / 0xc) * -0xc + 0x61));
      lVar6 = lVar6 + -1;
      uVar7 = iVar2 + uVar7 + iVar3 + iVar4 + iVar5;
      uVar1 = lVar8 + 1;
    } while (lVar6 != 0);
  }
  FUN_01012704(&DAT_010002b8,(long)(int)uVar7);
  return uVar7 & 1;
}

