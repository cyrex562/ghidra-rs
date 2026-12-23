
uint FUN_00424c34(uint param_1,uint param_2,uint param_3,uint param_4)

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
  uint uVar10;
  uint uVar11;
  int iVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint local_40 [4];
  undefined4 local_30;
  undefined4 uStack_2c;
  undefined4 local_28;
  undefined4 uStack_24;
  
  if ((param_2 == 0 && param_4 == 0) && (param_1 == 0 && param_3 == 0)) {
    uVar11 = 0;
  }
  else {
    uVar11 = (int)param_4 >> 0x1f;
    uVar13 = param_1 ^ uVar11;
    uVar14 = param_2 ^ uVar11;
    local_40[0] = uVar13 - uVar11;
    uVar15 = param_3 ^ uVar11;
    bVar1 = uVar14 - uVar11 < (uint)(uVar11 <= uVar13);
    local_40[1] = (uVar14 - uVar11) - (uint)(uVar11 > uVar13);
    local_40[2] = (uVar15 - uVar11) - (uint)(uVar11 >= uVar14 && !bVar1);
    iVar12 = LZCOUNT(local_40[0]) + 0x20;
    uVar13 = LZCOUNT(local_40[2]) + 0x20;
    local_40[3] = ((param_4 ^ uVar11) - uVar11) -
                  (uint)(uVar15 <= uVar11 && (uint)(uVar11 < uVar14 || bVar1) <= uVar15 - uVar11);
    if (local_40[3] != 0) {
      uVar13 = LZCOUNT(local_40[3]);
    }
    if (local_40[1] != 0) {
      iVar12 = LZCOUNT(local_40[1]);
    }
    if (local_40[2] == 0 && local_40[3] == 0) {
      uVar13 = iVar12 + 0x40;
    }
    if ((uVar13 ^ 0x7f) < 0x18) {
      uVar10 = local_40[0] << (0x17 - (uVar13 ^ 0x7f) & 0xff) ^ 0x800000;
    }
    else {
      uVar14 = 0x67 - uVar13;
      bVar4 = (byte)param_2;
      bVar5 = (byte)(param_2 >> 8);
      bVar6 = (byte)(param_2 >> 0x10);
      bVar2 = (byte)(param_2 >> 0x18);
      uVar15 = (uVar14 & 0x7f) >> 5;
      bVar7 = (byte)param_4;
      bVar8 = (byte)(param_4 >> 8);
      bVar9 = (byte)(param_4 >> 0x10);
      bVar3 = (byte)(param_4 >> 0x18);
      local_28 = 0;
      uStack_24 = 0;
      uVar11 = LZCOUNT((uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                        << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                     bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                               bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                             bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                           bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1)
                                        << 1 | bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 |
                                     bVar6 >> 5 & 1) << 1 | bVar6 >> 6 & 1) << 1 | bVar6 >> 7) << 8
                       | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) +
               0x20;
      local_30 = 0;
      uStack_2c = 0;
      bVar4 = (byte)param_1;
      bVar5 = (byte)(param_1 >> 8);
      bVar6 = (byte)(param_1 >> 0x10);
      bVar2 = (byte)(param_1 >> 0x18);
      if (param_1 != 0) {
        uVar11 = LZCOUNT((uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1
                                          ) << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                       bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                                 bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                               bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                             bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1
                                          ) << 1 | bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 |
                                       bVar6 >> 5 & 1) << 1 | bVar6 >> 6 & 1) << 1 | bVar6 >> 7) <<
                         8 | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                              bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                            bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                          bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
      }
      iVar12 = LZCOUNT((uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 | bVar7 >> 2 & 1)
                                        << 1 | bVar7 >> 3 & 1) << 1 | bVar7 >> 4 & 1) << 1 |
                                     bVar7 >> 5 & 1) << 1 | bVar7 >> 6 & 1) << 1 | bVar7 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 |
                                               bVar8 >> 2 & 1) << 1 | bVar8 >> 3 & 1) << 1 |
                                             bVar8 >> 4 & 1) << 1 | bVar8 >> 5 & 1) << 1 |
                                           bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar9 & 1) << 1 | bVar9 >> 1 & 1) << 1 | bVar9 >> 2 & 1)
                                        << 1 | bVar9 >> 3 & 1) << 1 | bVar9 >> 4 & 1) << 1 |
                                     bVar9 >> 5 & 1) << 1 | bVar9 >> 6 & 1) << 1 | bVar9 >> 7) << 8
                       | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
                                          ) << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7)) +
               0x20;
      bVar3 = (byte)param_3;
      bVar4 = (byte)(param_3 >> 8);
      bVar5 = (byte)(param_3 >> 0x10);
      bVar2 = (byte)(param_3 >> 0x18);
      if (param_3 != 0) {
        iVar12 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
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
        uVar11 = iVar12 + 0x40;
      }
      uVar10 = 0xffffffff;
      if (uVar11 == (uVar14 & 0x7f)) {
        uVar10 = 0xfffffffe;
      }
      uVar10 = uVar10 & (((local_40[uVar15 + 1] << 1) << (uVar14 & 0x1f ^ 0x1f) |
                         local_40[uVar15] >> (uVar14 & 0x1f)) ^ 0x1000000) + 1 >> 1;
    }
    uVar11 = uVar10 + (-uVar13 - 2 & 0xff) * 0x800000 | param_4 & 0x80000000;
  }
  return uVar11;
}

