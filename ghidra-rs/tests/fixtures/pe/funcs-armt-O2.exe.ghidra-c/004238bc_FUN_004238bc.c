
void FUN_004238bc(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 uint param_6)

{
  bool bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint local_58 [7];
  int iStack_3c;
  undefined4 local_38;
  undefined4 uStack_34;
  undefined4 local_30;
  undefined4 uStack_2c;
  
  if ((param_4 == 0 && param_6 == 0) && (param_3 == 0 && param_5 == 0)) {
    uVar7 = 0;
    uVar11 = 0;
    uVar6 = 0;
    uVar13 = 0;
  }
  else {
    uVar7 = (int)param_6 >> 0x1f;
    uVar6 = param_5 ^ uVar7;
    uVar11 = param_3 ^ uVar7;
    local_58[4] = uVar11 - uVar7;
    uVar13 = param_4 ^ uVar7;
    bVar1 = uVar13 - uVar7 < (uint)(uVar7 <= uVar11);
    local_58[5] = (uVar13 - uVar7) - (uint)(uVar7 > uVar11);
    local_58[6] = (uVar6 - uVar7) - (uint)(uVar7 >= uVar13 && !bVar1);
    iStack_3c = ((param_6 ^ uVar7) - uVar7) -
                (uint)(uVar6 <= uVar7 && (uint)(uVar7 < uVar13 || bVar1) <= uVar6 - uVar7);
    uVar6 = LZCOUNT(local_58[6]) + 0x20;
    if (iStack_3c != 0) {
      uVar6 = LZCOUNT(iStack_3c);
    }
    iVar10 = LZCOUNT(local_58[4]) + 0x20;
    if (local_58[5] != 0) {
      iVar10 = LZCOUNT(local_58[5]);
    }
    if (local_58[6] == 0 && iStack_3c == 0) {
      uVar6 = iVar10 + 0x40;
    }
    uVar11 = uVar6 ^ 0x7f;
    if (uVar11 < 0x71) {
      local_58[0] = local_58[4];
      local_58[1] = local_58[5];
      local_58[2] = local_58[6];
      local_58[3] = iStack_3c;
      iVar10 = -(0x70 - uVar11 >> 3 & 0xc);
      uVar12 = *(uint *)((int)local_58 + iVar10 + 8);
      uVar6 = 0x70 - uVar11 & 0x1f;
      uVar13 = *(uint *)((int)local_58 + iVar10 + 4);
      uVar8 = uVar6 ^ 0x1f;
      uVar7 = (uVar13 >> 1) >> uVar8 | uVar12 << uVar6;
      uVar13 = (*(uint *)((int)local_58 + iVar10) >> 1) >> uVar8 | uVar13 << uVar6;
      uVar9 = ((uVar12 >> 1) >> uVar8 | *(int *)((int)local_58 + iVar10 + 0xc) << uVar6) ^ 0x10000;
      uVar6 = *(uint *)((int)local_58 + iVar10) << uVar6;
    }
    else {
      uVar6 = 0xe - uVar6;
      uVar7 = (uVar6 & 0x7f) >> 5;
      local_30 = 0;
      uStack_2c = 0;
      local_38 = 0;
      uStack_34 = 0;
      uVar13 = uVar6 & 0x1f;
      uVar12 = uVar13 ^ 0x1f;
      uVar9 = local_58[uVar7 + 6] >> uVar13 | (local_58[uVar7 + 7] << 1) << uVar12;
      uVar8 = local_58[uVar7 + 5] >> uVar13 | (local_58[uVar7 + 6] << 1) << uVar12;
      uVar14 = local_58[uVar7 + 4] >> uVar13 | (local_58[uVar7 + 5] << 1) << uVar12;
      bVar3 = (byte)param_4;
      bVar4 = (byte)(param_4 >> 8);
      bVar5 = (byte)(param_4 >> 0x10);
      bVar2 = (byte)(param_4 >> 0x18);
      bVar1 = CARRY4(uVar8,(uint)(0xfffffffe < uVar14));
      uVar8 = uVar8 + (0xfffffffe < uVar14);
      uVar15 = uVar9 + bVar1;
      uVar12 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
                                        << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                     bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                               bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                             bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                           bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1)
                                        << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                     bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8
                       | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) +
               0x20;
      uVar7 = (local_58[uVar7 + 7] >> uVar13 ^ 0x20000) + (uint)CARRY4(uVar9,(uint)bVar1);
      bVar3 = (byte)param_3;
      bVar4 = (byte)(param_3 >> 8);
      bVar5 = (byte)(param_3 >> 0x10);
      bVar2 = (byte)(param_3 >> 0x18);
      if (param_3 != 0) {
        uVar12 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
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
      bVar3 = (byte)param_6;
      bVar4 = (byte)(param_6 >> 8);
      bVar5 = (byte)(param_6 >> 0x10);
      bVar2 = (byte)(param_6 >> 0x18);
      uVar13 = uVar8 >> 1 | uVar15 * -0x80000000;
      iVar10 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
                                        << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                     bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                               bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                             bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                           bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1)
                                        << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                     bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8
                       | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) +
               0x20;
      bVar3 = (byte)param_5;
      bVar4 = (byte)(param_5 >> 8);
      bVar5 = (byte)(param_5 >> 0x10);
      bVar2 = (byte)(param_5 >> 0x18);
      if (param_5 != 0) {
        iVar10 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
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
      if (param_3 == 0 && param_4 == 0) {
        uVar12 = iVar10 + 0x40;
      }
      uVar9 = uVar7 >> 1;
      uVar7 = (uint)((uVar7 & 1) != 0) << 0x1f | uVar15 >> 1;
      uVar6 = ((uint)((uVar8 & 1) != 0) << 0x1f | uVar14 + 1 >> 1) &
              ~(uint)(uVar12 == (uVar6 & 0x7f));
    }
    uVar11 = uVar9 + uVar11 * 0x10000 + 0x3fff0000 | param_6 & 0x80000000;
  }
  *param_1 = uVar6;
  param_1[1] = uVar13;
  param_1[2] = uVar7;
  param_1[3] = uVar11;
  return;
}

