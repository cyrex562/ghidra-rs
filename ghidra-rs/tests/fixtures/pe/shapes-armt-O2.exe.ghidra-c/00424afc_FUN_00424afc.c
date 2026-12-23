
void FUN_00424afc(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 uint param_6)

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
  ushort uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint local_58 [6];
  int local_40;
  int iStack_3c;
  undefined4 local_38;
  undefined4 uStack_34;
  undefined4 local_30;
  undefined4 uStack_2c;
  
  if ((param_4 == 0 && param_6 == 0) && (param_3 == 0 && param_5 == 0)) {
    uVar10 = 0;
    uVar12 = 0;
    uVar11 = 0;
  }
  else {
    uVar12 = (int)param_6 >> 0x1f;
    uVar11 = param_5 ^ uVar12;
    uVar13 = param_3 ^ uVar12;
    local_58[4] = uVar13 - uVar12;
    uVar15 = param_4 ^ uVar12;
    bVar1 = uVar15 - uVar12 < (uint)(uVar12 <= uVar13);
    local_58[5] = (uVar15 - uVar12) - (uint)(uVar12 > uVar13);
    local_40 = (uVar11 - uVar12) - (uint)(uVar12 >= uVar15 && !bVar1);
    iStack_3c = ((param_6 ^ uVar12) - uVar12) -
                (uint)(uVar11 <= uVar12 && (uint)(uVar12 < uVar15 || bVar1) <= uVar11 - uVar12);
    uVar13 = LZCOUNT(local_40) + 0x20;
    if (iStack_3c != 0) {
      uVar13 = LZCOUNT(iStack_3c);
    }
    iVar14 = LZCOUNT(local_58[4]) + 0x20;
    if (local_58[5] != 0) {
      iVar14 = LZCOUNT(local_58[5]);
    }
    if (local_40 == 0 && iStack_3c == 0) {
      uVar13 = iVar14 + 0x40;
    }
    if ((uVar13 ^ 0x7f) < 0x40) {
      local_58[0] = local_58[4];
      local_58[1] = local_58[5];
      local_58[2] = local_40;
      iVar14 = -((uVar13 ^ 0x40) >> 3 & 0xc);
      uVar12 = (uVar13 ^ 0x40) & 0x1f;
      uVar15 = *(uint *)((int)local_58 + iVar14 + 4);
      uVar11 = uVar15 << uVar12 | (*(uint *)((int)local_58 + iVar14) >> 1) >> (uVar12 ^ 0x1f);
      uVar10 = (ushort)(*(int *)((int)local_58 + iVar14 + 8) << uVar12) |
               (ushort)((uVar15 >> 1) >> (uVar12 ^ 0x1f));
      uVar12 = *(uint *)((int)local_58 + iVar14) << uVar12;
    }
    else {
      uVar18 = uVar13 ^ 0x3f;
      uVar12 = (uVar18 & 0x7f) >> 5;
      local_30 = 0;
      uStack_2c = 0;
      local_38 = 0;
      uStack_34 = 0;
      uVar19 = uVar18 & 0x1f;
      uVar17 = uVar19 ^ 0x1f;
      uVar11 = local_58[uVar12 + 5] >> uVar19 | (local_58[uVar12 + 6] << 1) << uVar17;
      uVar15 = local_58[uVar12 + 4] >> uVar19 | (local_58[uVar12 + 5] << 1) << uVar17;
      uVar16 = uVar11 + (0xfffffffe < uVar15);
      uVar17 = (local_58[uVar12 + 6] >> uVar19 | (local_58[uVar12 + 7] << 1) << uVar17) +
               (uint)CARRY4(uVar11,(uint)(0xfffffffe < uVar15));
      bVar4 = (byte)param_3;
      bVar5 = (byte)(param_3 >> 8);
      bVar6 = (byte)(param_3 >> 0x10);
      bVar2 = (byte)(param_3 >> 0x18);
      uVar11 = uVar16 >> 1 | uVar17 * -0x80000000;
      bVar7 = (byte)param_4;
      bVar8 = (byte)(param_4 >> 8);
      bVar9 = (byte)(param_4 >> 0x10);
      bVar3 = (byte)(param_4 >> 0x18);
      uVar12 = LZCOUNT((uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 | bVar7 >> 2 & 1)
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
      if (param_3 != 0) {
        uVar12 = LZCOUNT((uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1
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
      bVar4 = (byte)param_6;
      bVar5 = (byte)(param_6 >> 8);
      bVar6 = (byte)(param_6 >> 0x10);
      bVar2 = (byte)(param_6 >> 0x18);
      bVar7 = (byte)param_5;
      bVar8 = (byte)(param_5 >> 8);
      bVar9 = (byte)(param_5 >> 0x10);
      bVar3 = (byte)(param_5 >> 0x18);
      iVar14 = LZCOUNT((uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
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
      if (param_5 != 0) {
        iVar14 = LZCOUNT((uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 | bVar7 >> 2 & 1
                                          ) << 1 | bVar7 >> 3 & 1) << 1 | bVar7 >> 4 & 1) << 1 |
                                       bVar7 >> 5 & 1) << 1 | bVar7 >> 6 & 1) << 1 | bVar7 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 |
                                                 bVar8 >> 2 & 1) << 1 | bVar8 >> 3 & 1) << 1 |
                                               bVar8 >> 4 & 1) << 1 | bVar8 >> 5 & 1) << 1 |
                                             bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar9 & 1) << 1 | bVar9 >> 1 & 1) << 1 | bVar9 >> 2 & 1
                                          ) << 1 | bVar9 >> 3 & 1) << 1 | bVar9 >> 4 & 1) << 1 |
                                       bVar9 >> 5 & 1) << 1 | bVar9 >> 6 & 1) << 1 | bVar9 >> 7) <<
                         8 | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                              bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                            bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                          bVar3 >> 6 & 1) << 1 | bVar3 >> 7));
      }
      if (param_3 == 0 && param_4 == 0) {
        uVar12 = iVar14 + 0x40;
      }
      uVar12 = ((uint)((uVar16 & 1) != 0) << 0x1f | uVar15 + 1 >> 1) &
               ~(uint)(uVar12 == (uVar18 & 0x7f));
      uVar10 = (ushort)((uVar17 & 0xffff) >> 1);
    }
    uVar11 = uVar11 | 0x80000000;
    uVar10 = uVar10 + (short)(uVar13 ^ 0x7f) + 0x3fff | (ushort)(param_6 >> 0x10) & 0x8000;
  }
  *(ushort *)(param_1 + 2) = uVar10;
  *param_1 = uVar12;
  param_1[1] = uVar11;
  return;
}

