
uint FUN_10024dc0(uint param_1,uint param_2,uint param_3,uint param_4)

{
  bool bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  byte bVar9;
  byte bVar10;
  byte bVar11;
  byte bVar12;
  byte bVar13;
  uint uVar14;
  uint uVar15;
  int iVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint local_48 [4];
  undefined4 local_38;
  undefined4 uStack_34;
  undefined4 local_30;
  undefined4 uStack_2c;
  
  if ((param_2 == 0 && param_4 == 0) && (param_1 == 0 && param_3 == 0)) {
    local_48[0] = 0;
  }
  else {
    uVar19 = (int)param_4 >> 0x1f;
    uVar14 = param_1 ^ uVar19;
    uVar15 = param_2 ^ uVar19;
    local_48[0] = uVar14 - uVar19;
    uVar18 = param_3 ^ uVar19;
    bVar1 = uVar15 - uVar19 < (uint)(uVar19 <= uVar14);
    local_48[1] = (uVar15 - uVar19) - (uint)(uVar19 > uVar14);
    local_48[2] = (uVar18 - uVar19) - (uint)(uVar19 >= uVar15 && !bVar1);
    local_48[3] = ((param_4 ^ uVar19) - uVar19) -
                  (uint)(uVar18 <= uVar19 && (uint)(uVar19 < uVar15 || bVar1) <= uVar18 - uVar19);
    uVar19 = LZCOUNT(local_48[2]) + 0x20;
    if (local_48[3] != 0) {
      uVar19 = LZCOUNT(local_48[3]);
    }
    iVar16 = LZCOUNT(local_48[0]) + 0x20;
    if (local_48[1] != 0) {
      iVar16 = LZCOUNT(local_48[1]);
    }
    if (local_48[2] == 0 && local_48[3] == 0) {
      uVar19 = iVar16 + 0x40;
    }
    if ((uVar19 ^ 0x7f) < 0x35) {
      uVar19 = 0x34 - (uVar19 ^ 0x7f) & 0x3f;
      local_48[0] = local_48[0] << uVar19;
      if (-1 < (int)(uVar19 - 0x20)) {
        local_48[0] = 0;
      }
    }
    else {
      uVar19 = 0x4a - uVar19;
      local_30 = 0;
      uStack_2c = 0;
      local_38 = 0;
      uStack_34 = 0;
      uVar15 = (uVar19 & 0x7f) >> 5;
      bVar5 = (byte)param_4;
      bVar6 = (byte)(param_4 >> 8);
      bVar7 = (byte)(param_4 >> 0x10);
      bVar2 = (byte)(param_4 >> 0x18);
      uVar18 = uVar19 & 0x1f;
      uVar14 = (local_48[uVar15 + 1] << 1) << (uVar18 ^ 0x1f) | local_48[uVar15] >> uVar18;
      bVar8 = (byte)param_1;
      bVar9 = (byte)(param_1 >> 8);
      bVar10 = (byte)(param_1 >> 0x10);
      bVar3 = (byte)(param_1 >> 0x18);
      bVar11 = (byte)param_2;
      bVar12 = (byte)(param_2 >> 8);
      bVar13 = (byte)(param_2 >> 0x10);
      bVar4 = (byte)(param_2 >> 0x18);
      iVar16 = LZCOUNT((uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1)
                                        << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                     bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 |
                                               bVar6 >> 2 & 1) << 1 | bVar6 >> 3 & 1) << 1 |
                                             bVar6 >> 4 & 1) << 1 | bVar6 >> 5 & 1) << 1 |
                                           bVar6 >> 6 & 1) << 1 | bVar6 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 | bVar7 >> 2 & 1)
                                        << 1 | bVar7 >> 3 & 1) << 1 | bVar7 >> 4 & 1) << 1 |
                                     bVar7 >> 5 & 1) << 1 | bVar7 >> 6 & 1) << 1 | bVar7 >> 7) << 8
                       | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) +
               0x20;
      uVar17 = LZCOUNT((uint)(byte)((((((((bVar11 & 1) << 1 | bVar11 >> 1 & 1) << 1 |
                                        bVar11 >> 2 & 1) << 1 | bVar11 >> 3 & 1) << 1 |
                                      bVar11 >> 4 & 1) << 1 | bVar11 >> 5 & 1) << 1 |
                                    bVar11 >> 6 & 1) << 1 | bVar11 >> 7) << 0x18 |
                       (uint)(byte)((((((((bVar12 & 1) << 1 | bVar12 >> 1 & 1) << 1 |
                                        bVar12 >> 2 & 1) << 1 | bVar12 >> 3 & 1) << 1 |
                                      bVar12 >> 4 & 1) << 1 | bVar12 >> 5 & 1) << 1 |
                                    bVar12 >> 6 & 1) << 1 | bVar12 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar13 & 1) << 1 | bVar13 >> 1 & 1) << 1 |
                                        bVar13 >> 2 & 1) << 1 | bVar13 >> 3 & 1) << 1 |
                                      bVar13 >> 4 & 1) << 1 | bVar13 >> 5 & 1) << 1 |
                                    bVar13 >> 6 & 1) << 1 | bVar13 >> 7) << 8 |
                       (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                        << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                     bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7)) +
               0x20;
      if (param_1 != 0) {
        uVar17 = LZCOUNT((uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 | bVar8 >> 2 & 1
                                          ) << 1 | bVar8 >> 3 & 1) << 1 | bVar8 >> 4 & 1) << 1 |
                                       bVar8 >> 5 & 1) << 1 | bVar8 >> 6 & 1) << 1 | bVar8 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar9 & 1) << 1 | bVar9 >> 1 & 1) << 1 |
                                                 bVar9 >> 2 & 1) << 1 | bVar9 >> 3 & 1) << 1 |
                                               bVar9 >> 4 & 1) << 1 | bVar9 >> 5 & 1) << 1 |
                                             bVar9 >> 6 & 1) << 1 | bVar9 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar10 & 1) << 1 | bVar10 >> 1 & 1) << 1 |
                                          bVar10 >> 2 & 1) << 1 | bVar10 >> 3 & 1) << 1 |
                                        bVar10 >> 4 & 1) << 1 | bVar10 >> 5 & 1) << 1 |
                                      bVar10 >> 6 & 1) << 1 | bVar10 >> 7) << 8 |
                         (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
                                          ) << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7));
      }
      bVar3 = (byte)param_3;
      bVar4 = (byte)(param_3 >> 8);
      bVar5 = (byte)(param_3 >> 0x10);
      bVar2 = (byte)(param_3 >> 0x18);
      if (param_3 != 0) {
        iVar16 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
                                          ) << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                                 bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                               bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                             bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1
                                          ) << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                       bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) <<
                         8 | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                              bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                            bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                          bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
      }
      if (param_1 == 0 && param_2 == 0) {
        uVar17 = iVar16 + 0x40;
      }
      local_48[0] = ((uint)((((local_48[uVar15 + 2] << 1) << (uVar18 ^ 0x1f) |
                             local_48[uVar15 + 1] >> uVar18) + (uint)(0xfffffffe < uVar14) & 1) != 0
                           ) << 0x1f | uVar14 + 1 >> 1) & ~(uint)(uVar17 == (uVar19 & 0x7f));
    }
  }
  return local_48[0];
}

