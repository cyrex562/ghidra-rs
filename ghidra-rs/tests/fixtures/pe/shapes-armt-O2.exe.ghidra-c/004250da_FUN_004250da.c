
uint FUN_004250da(uint param_1,uint param_2)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  
  if (param_1 == 0 && param_2 == 0) {
    return 0;
  }
  uVar6 = (int)param_2 >> 0x1f;
  uVar5 = (param_1 ^ uVar6) - uVar6;
  uVar7 = LZCOUNT(uVar5) + 0x20;
  uVar6 = ((param_2 ^ uVar6) - uVar6) - (uint)((param_1 ^ uVar6) < uVar6);
  if (uVar6 != 0) {
    uVar7 = LZCOUNT(uVar6);
  }
  if ((uVar7 ^ 0x3f) < 0x35) {
    uVar6 = (uVar7 ^ 0x3f) & 0x3f;
    uVar5 = uVar5 << (0x34 - uVar6 & 0xff);
    if (-1 < (int)(0x14 - uVar6)) {
      uVar5 = 0;
    }
  }
  else {
    bVar2 = (byte)param_2;
    bVar3 = (byte)(param_2 >> 8);
    bVar4 = (byte)(param_2 >> 0x10);
    bVar1 = (byte)(param_2 >> 0x18);
    uVar8 = 10 - uVar7 & 0x3f;
    uVar9 = uVar8 - 0x20;
    uVar7 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1) <<
                                     1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                  bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 0x18
                    | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
                                       << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                    bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                      0x10 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                              bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                            bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                          bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8 |
                    (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1) <<
                                     1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                  bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) + 0x20;
    uVar5 = uVar6 << (0x20 - uVar8 & 0xff) | uVar5 >> uVar8;
    if (-1 < (int)uVar9) {
      uVar5 = uVar6 >> (uVar9 & 0xff);
    }
    uVar6 = uVar6 >> uVar8;
    if (-1 < (int)uVar9) {
      uVar6 = 0;
    }
    bVar2 = (byte)param_1;
    bVar3 = (byte)(param_1 >> 8);
    bVar4 = (byte)(param_1 >> 0x10);
    bVar1 = (byte)(param_1 >> 0x18);
    if (param_1 != 0) {
      uVar7 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1)
                                       << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                    bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                      0x18 | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                              bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                            bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                          bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                      (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                       << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                    bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8 |
                      (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1)
                                       << 1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                    bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
    }
    uVar5 = ((uint)((uVar6 + (0xfffffffe < uVar5) & 1) != 0) << 0x1f | uVar5 + 1 >> 1) &
            ~(uint)(uVar7 == uVar8);
  }
  return uVar5;
}

