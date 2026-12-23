
void FUN_004221b0(uint *param_1,undefined4 param_2,uint param_3,int param_4,int param_5,int param_6)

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
  uint uVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint local_58 [7];
  int iStack_3c;
  undefined4 local_38;
  undefined4 uStack_34;
  undefined4 local_30;
  undefined4 uStack_2c;
  
  if ((param_4 == 0 && param_6 == 0) && (param_3 == 0 && param_5 == 0)) {
    uVar13 = 0;
    uVar19 = 0;
    uVar10 = 0;
    uVar11 = 0;
  }
  else {
    uVar13 = LZCOUNT(param_5) + 0x20;
    if (param_6 != 0) {
      uVar13 = LZCOUNT(param_6);
    }
    iVar15 = LZCOUNT(param_3) + 0x20;
    if (param_4 != 0) {
      iVar15 = LZCOUNT(param_4);
    }
    if (param_5 == 0 && param_6 == 0) {
      uVar13 = iVar15 + 0x40;
    }
    uVar19 = uVar13 ^ 0x7f;
    if (uVar19 < 0x71) {
      local_58[1] = param_4;
      local_58[2] = param_5;
      local_58[0] = param_3;
      local_58[3] = param_6;
      iVar15 = -(0x70 - uVar19 >> 3 & 0xc);
      uVar11 = *(uint *)((int)local_58 + iVar15 + 4);
      uVar14 = *(uint *)((int)local_58 + iVar15 + 8);
      uVar10 = 0x70 - uVar19 & 0x1f;
      uVar16 = uVar10 ^ 0x1f;
      uVar13 = (uVar11 >> 1) >> uVar16 | uVar14 << uVar10;
      uVar11 = (*(uint *)((int)local_58 + iVar15) >> 1) >> uVar16 | uVar11 << uVar10;
      uVar12 = (*(int *)((int)local_58 + iVar15 + 0xc) << uVar10 | (uVar14 >> 1) >> uVar16) ^
               0x10000;
      uVar10 = *(uint *)((int)local_58 + iVar15) << uVar10;
    }
    else {
      uVar13 = 0xe - uVar13;
      local_58[6] = param_5;
      iStack_3c = param_6;
      uVar11 = (uVar13 & 0x7f) >> 5;
      local_30 = 0;
      uStack_2c = 0;
      local_38 = 0;
      uStack_34 = 0;
      local_58[4] = param_3;
      local_58[5] = param_4;
      uVar14 = uVar13 & 0x1f;
      uVar16 = uVar14 ^ 0x1f;
      uVar18 = local_58[uVar11 + 6] >> uVar14 | (local_58[uVar11 + 7] << 1) << uVar16;
      uVar10 = local_58[uVar11 + 5] >> uVar14 | (local_58[uVar11 + 6] << 1) << uVar16;
      uVar16 = (local_58[uVar11 + 5] << 1) << uVar16 | local_58[uVar11 + 4] >> uVar14;
      bVar1 = CARRY4(uVar10,(uint)(0xfffffffe < uVar16));
      uVar10 = uVar10 + (0xfffffffe < uVar16);
      uVar17 = uVar18 + bVar1;
      uVar18 = (local_58[uVar11 + 7] >> uVar14 ^ 0x20000) + (uint)CARRY4(uVar18,(uint)bVar1);
      bVar4 = (byte)param_4;
      bVar5 = (byte)((uint)param_4 >> 8);
      bVar6 = (byte)((uint)param_4 >> 0x10);
      bVar2 = (byte)((uint)param_4 >> 0x18);
      bVar7 = (byte)param_3;
      bVar8 = (byte)(param_3 >> 8);
      bVar9 = (byte)(param_3 >> 0x10);
      bVar3 = (byte)(param_3 >> 0x18);
      uVar14 = LZCOUNT((uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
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
      if (param_3 != 0) {
        uVar14 = LZCOUNT((uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 | bVar7 >> 2 & 1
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
      bVar3 = (byte)param_6;
      bVar4 = (byte)((uint)param_6 >> 8);
      bVar5 = (byte)((uint)param_6 >> 0x10);
      bVar2 = (byte)((uint)param_6 >> 0x18);
      uVar11 = uVar10 >> 1 | uVar17 * -0x80000000;
      iVar15 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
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
      bVar4 = (byte)((uint)param_5 >> 8);
      bVar5 = (byte)((uint)param_5 >> 0x10);
      bVar2 = (byte)((uint)param_5 >> 0x18);
      if (param_5 != 0) {
        iVar15 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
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
        uVar14 = iVar15 + 0x40;
      }
      uVar12 = uVar18 >> 1;
      uVar10 = ((uint)((uVar10 & 1) != 0) << 0x1f | uVar16 + 1 >> 1) &
               ~(uint)(uVar14 == (uVar13 & 0x7f));
      uVar13 = (uint)((uVar18 & 1) != 0) << 0x1f | uVar17 >> 1;
    }
    uVar19 = uVar12 + uVar19 * 0x10000 + 0x3fff0000;
  }
  *param_1 = uVar10;
  param_1[1] = uVar11;
  param_1[2] = uVar13;
  param_1[3] = uVar19;
  return;
}

