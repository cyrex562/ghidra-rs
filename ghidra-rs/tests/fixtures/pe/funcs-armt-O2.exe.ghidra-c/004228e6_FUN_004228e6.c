
uint FUN_004228e6(uint param_1,uint param_2)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  
  if (param_1 == 0 && param_2 == 0) {
    return 0;
  }
  uVar9 = LZCOUNT(param_1) + 0x20;
  if (param_2 != 0) {
    uVar9 = LZCOUNT(param_2);
  }
  if ((uVar9 ^ 0x3f) < 0x35) {
    uVar10 = (uVar9 ^ 0x3f) & 0x3f;
    uVar9 = param_1 << (0x34 - uVar10 & 0xff);
    if (-1 < (int)(0x14 - uVar10)) {
      uVar9 = 0;
    }
  }
  else {
    bVar3 = (byte)param_1;
    bVar4 = (byte)(param_1 >> 8);
    bVar5 = (byte)(param_1 >> 0x10);
    bVar1 = (byte)(param_1 >> 0x18);
    uVar9 = 10 - uVar9 & 0x3f;
    uVar12 = param_1 >> uVar9 | param_2 << (0x20 - uVar9 & 0xff);
    uVar10 = uVar9 - 0x20;
    if (-1 < (int)uVar10) {
      uVar12 = param_2 >> (uVar10 & 0xff);
    }
    uVar11 = param_2 >> uVar9;
    bVar6 = (byte)param_2;
    bVar7 = (byte)(param_2 >> 8);
    bVar8 = (byte)(param_2 >> 0x10);
    bVar2 = (byte)(param_2 >> 0x18);
    if (-1 < (int)uVar10) {
      uVar11 = 0;
    }
    uVar10 = LZCOUNT((uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1) <<
                                      1 | bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 |
                                   bVar6 >> 5 & 1) << 1 | bVar6 >> 6 & 1) << 1 | bVar6 >> 7) << 0x18
                     | (uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 | bVar7 >> 2 & 1)
                                        << 1 | bVar7 >> 3 & 1) << 1 | bVar7 >> 4 & 1) << 1 |
                                     bVar7 >> 5 & 1) << 1 | bVar7 >> 6 & 1) << 1 | bVar7 >> 7) <<
                       0x10 | (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 |
                                               bVar8 >> 2 & 1) << 1 | bVar8 >> 3 & 1) << 1 |
                                             bVar8 >> 4 & 1) << 1 | bVar8 >> 5 & 1) << 1 |
                                           bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 8 |
                     (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1) <<
                                      1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                   bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) + 0x20
    ;
    if (param_1 != 0) {
      uVar10 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
                                        << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                     bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                               bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                             bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                           bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1)
                                        << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                     bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8
                       | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1
                                          ) << 1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                       bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
    }
    uVar9 = ((uint)((uVar11 + (0xfffffffe < uVar12) & 1) != 0) << 0x1f | uVar12 + 1 >> 1) &
            ~(uint)(uVar10 == uVar9);
  }
  return uVar9;
}

