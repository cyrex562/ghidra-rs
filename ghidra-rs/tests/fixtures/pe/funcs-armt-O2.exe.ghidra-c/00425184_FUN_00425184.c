
uint FUN_00425184(uint param_1,uint param_2)

{
  uint uVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  
  if (param_1 == 0 && param_2 == 0) {
    return 0;
  }
  uVar1 = (int)param_2 >> 0x1f;
  uVar11 = (param_1 ^ uVar1) - uVar1;
  uVar8 = ((param_2 ^ uVar1) - uVar1) - (uint)((param_1 ^ uVar1) < uVar1);
  uVar7 = LZCOUNT(uVar11) + 0x20;
  if (uVar8 != 0) {
    uVar7 = LZCOUNT(uVar8);
  }
  uVar10 = uVar7 ^ 0x3f;
  if (uVar10 < 0xb) {
    uVar8 = uVar11 << (10 - (uVar10 & 0xf) & 0xff) ^ 0x400;
  }
  else {
    bVar3 = (byte)param_2;
    bVar4 = (byte)(param_2 >> 8);
    bVar5 = (byte)(param_2 >> 0x10);
    bVar2 = (byte)(param_2 >> 0x18);
    uVar9 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1) <<
                                     1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                  bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x18
                    | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                       << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                    bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) <<
                      0x10 | (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                              bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                            bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                          bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8 |
                    (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1) <<
                                     1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                  bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) + 0x20;
    bVar3 = (byte)param_1;
    bVar4 = (byte)(param_1 >> 8);
    bVar5 = (byte)(param_1 >> 0x10);
    bVar2 = (byte)(param_1 >> 0x18);
    if (param_1 != 0) {
      uVar9 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
                                       << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                    bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                      0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                              bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                            bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                          bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                      (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1)
                                       << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                    bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8 |
                      (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1)
                                       << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                    bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
    }
    uVar6 = 0x34 - uVar7 & 0x3f;
    uVar11 = uVar11 >> uVar6 | uVar8 << (0x20 - uVar6 & 0xff);
    if (-1 < (int)(uVar6 - 0x20)) {
      uVar11 = uVar8 >> (uVar6 - 0x20 & 0xff);
    }
    if (0xf < uVar10) {
      return uVar1 & 0xffff8000 | 0x7c00;
    }
    uVar8 = ~(uint)(uVar6 == uVar9) & ((uVar11 ^ 0x800) + 1 & 0xffff) >> 1;
  }
  return uVar8 + (0x4e - uVar7) * 0x400 | uVar1 & 0xffff8000;
}

