
uint FUN_10022d80(uint param_1,int param_2,int param_3,int param_4)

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
  int iVar12;
  uint uVar13;
  uint uVar14;
  uint local_48 [4];
  undefined4 uStack_38;
  undefined4 local_34;
  undefined4 uStack_30;
  undefined4 local_2c;
  
  if ((param_1 == 0 && param_3 == 0) && (param_2 == 0 && param_4 == 0)) {
    uVar14 = 0;
  }
  else {
    uVar14 = LZCOUNT(param_3) + 0x20;
    iVar12 = LZCOUNT(param_1) + 0x20;
    if (param_4 != 0) {
      uVar14 = LZCOUNT(param_4);
    }
    if (param_2 != 0) {
      iVar12 = LZCOUNT(param_2);
    }
    if (param_3 == 0 && param_4 == 0) {
      uVar14 = iVar12 + 0x40;
    }
    if ((uVar14 ^ 0x7f) < 0x35) {
      uVar9 = 0x34 - (uVar14 ^ 0x7f) & 0x3f;
      uVar14 = param_1 << uVar9;
      if (-1 < (int)(uVar9 - 0x20)) {
        uVar14 = 0;
      }
    }
    else {
      uVar14 = 0x4a - uVar14;
      local_48[0] = param_1;
      local_48[1] = param_2;
      local_48[2] = param_3;
      local_48[3] = param_4;
      uStack_38 = 0;
      uVar13 = (uVar14 & 0x7f) >> 5;
      local_2c = 0;
      uVar9 = uVar14 & 0x1f;
      local_34 = 0;
      uStack_30 = 0;
      bVar2 = (byte)param_4;
      bVar3 = (byte)((uint)param_4 >> 8);
      bVar4 = (byte)((uint)param_4 >> 0x10);
      bVar1 = (byte)((uint)param_4 >> 0x18);
      iVar12 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1)
                                        << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                     bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                               bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                             bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                           bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                        << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                     bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8
                       | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1
                                          ) << 1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                       bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) +
               0x20;
      uVar11 = (local_48[uVar13 + 1] << 1) << (uVar9 ^ 0x1f) | local_48[uVar13] >> uVar9;
      bVar3 = (byte)param_1;
      bVar4 = (byte)(param_1 >> 8);
      bVar5 = (byte)(param_1 >> 0x10);
      bVar1 = (byte)(param_1 >> 0x18);
      bVar6 = (byte)param_2;
      bVar7 = (byte)((uint)param_2 >> 8);
      bVar8 = (byte)((uint)param_2 >> 0x10);
      bVar2 = (byte)((uint)param_2 >> 0x18);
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
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) +
               0x20;
      if (param_1 != 0) {
        uVar10 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
                                          ) << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                                 bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                               bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                             bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1
                                          ) << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                       bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) <<
                         8 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                              bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                            bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                          bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
      }
      bVar2 = (byte)param_3;
      bVar3 = (byte)((uint)param_3 >> 8);
      bVar4 = (byte)((uint)param_3 >> 0x10);
      bVar1 = (byte)((uint)param_3 >> 0x18);
      if (param_3 != 0) {
        iVar12 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                                 bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                               bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                             bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1
                                          ) << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                       bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) <<
                         8 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                              bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                            bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                          bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
      }
      if (param_1 == 0 && param_2 == 0) {
        uVar10 = iVar12 + 0x40;
      }
      uVar14 = ((uint)((((local_48[uVar13 + 2] << 1) << (uVar9 ^ 0x1f) |
                        local_48[uVar13 + 1] >> uVar9) + (uint)(0xfffffffe < uVar11) & 1) != 0) <<
                0x1f | uVar11 + 1 >> 1) & ~(uint)(uVar10 == (uVar14 & 0x7f));
    }
  }
  return uVar14;
}

