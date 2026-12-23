
uint FUN_004254f4(uint param_1,uint param_2)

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
  uint uVar13;
  uint uVar14;
  
  if (param_1 == 0 && param_2 == 0) {
    return 0;
  }
  uVar12 = (int)param_2 >> 0x1f;
  uVar11 = (param_1 ^ uVar12) - uVar12;
  uVar13 = LZCOUNT(uVar11) + 0x20;
  uVar12 = ((param_2 ^ uVar12) - uVar12) - (uint)((param_1 ^ uVar12) < uVar12);
  if (uVar12 != 0) {
    uVar13 = LZCOUNT(uVar12);
  }
  uVar14 = uVar13 ^ 0x3f;
  if (uVar14 < 0x18) {
    uVar9 = uVar11 << (0x17 - uVar14 & 0xff) ^ 0x800000;
  }
  else {
    bVar3 = (byte)param_2;
    bVar4 = (byte)(param_2 >> 8);
    bVar5 = (byte)(param_2 >> 0x10);
    bVar1 = (byte)(param_2 >> 0x18);
    bVar6 = (byte)param_1;
    bVar7 = (byte)(param_1 >> 8);
    bVar8 = (byte)(param_1 >> 0x10);
    bVar2 = (byte)(param_1 >> 0x18);
    uVar10 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1) <<
                                      1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                   bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x18
                     | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                        << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                     bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) <<
                       0x10 | (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                               bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                             bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                           bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8 |
                     (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1) <<
                                      1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                   bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) + 0x20
    ;
    uVar13 = 0x27 - uVar13 & 0x3f;
    if (param_1 != 0) {
      uVar10 = LZCOUNT((uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1)
                                        << 1 | bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 |
                                     bVar6 >> 5 & 1) << 1 | bVar6 >> 6 & 1) << 1 | bVar6 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 |
                                               bVar7 >> 2 & 1) << 1 | bVar7 >> 3 & 1) << 1 |
                                             bVar7 >> 4 & 1) << 1 | bVar7 >> 5 & 1) << 1 |
                                           bVar7 >> 6 & 1) << 1 | bVar7 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 | bVar8 >> 2 & 1)
                                        << 1 | bVar8 >> 3 & 1) << 1 | bVar8 >> 4 & 1) << 1 |
                                     bVar8 >> 5 & 1) << 1 | bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 8
                       | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
    }
    uVar9 = 0xffffffff;
    if (uVar10 == uVar13) {
      uVar9 = 0xfffffffe;
    }
    uVar11 = uVar11 >> uVar13 | uVar12 << (0x20 - uVar13 & 0xff);
    if (-1 < (int)(uVar13 - 0x20)) {
      uVar11 = uVar12 >> (uVar13 - 0x20 & 0xff);
    }
    uVar9 = uVar9 & (uVar11 ^ 0x1000000) + 1 >> 1;
  }
  return uVar9 + uVar14 * 0x800000 + 0x3f800000 | param_2 & 0x80000000;
}

