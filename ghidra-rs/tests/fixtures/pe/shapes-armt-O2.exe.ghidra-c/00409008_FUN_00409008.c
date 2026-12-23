
void FUN_00409008(uint *param_1,uint *param_2,uint param_3)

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
  uint uVar15;
  int iVar16;
  int iVar17;
  uint uVar18;
  uint uVar19;
  undefined8 uVar20;
  uint local_78 [15];
  uint local_3c;
  undefined4 local_38;
  undefined4 uStack_34;
  undefined4 local_30;
  undefined4 uStack_2c;
  
  local_78[0xb] = param_2[3];
  if ((~local_78[0xb] & 0x7fff0000) == 0) {
LAB_004090a4:
    uVar20 = *(undefined8 *)(param_2 + 2);
    *(undefined8 *)param_1 = *(undefined8 *)param_2;
    *(undefined8 *)(param_1 + 2) = uVar20;
    return;
  }
  local_78[0xc] = *param_2;
  local_78[0xd] = param_2[1];
  local_78[0xe] = param_2[2];
  if (0x7fff0000 < (local_78[0xb] & 0x7fffffff) ||
      (local_78[0xb] & 0x7fffffff) + 0x80010000 <
      (uint)(local_78[0xe] != 0 ||
            local_78[0xe] < (local_78[0xd] != 0 || local_78[0xd] < (local_78[0xc] != 0))))
  goto LAB_004090a4;
  uVar13 = local_78[0xe] << 1 | local_78[0xd] >> 0x1f;
  iVar17 = LZCOUNT(uVar13) + 0x20;
  uVar10 = local_78[0xb] << 1 | local_78[0xe] >> 0x1f;
  if (uVar10 != 0) {
    iVar17 = LZCOUNT(uVar10);
  }
  uVar12 = local_78[0xd] << 1 | local_78[0xc] >> 0x1f;
  iVar16 = LZCOUNT(local_78[0xc] << 1) + 0x20;
  if (uVar12 != 0) {
    iVar16 = LZCOUNT(uVar12);
  }
  uVar12 = local_78[0xb] & 0x80000000;
  uVar14 = (local_78[0xb] & 0x7fffffff) >> 0x10;
  if (uVar10 == 0 && uVar13 == 0) {
    iVar17 = iVar16 + 0x40;
  }
  if (uVar14 == 0) {
    uVar14 = 0xf - iVar17;
  }
  if ((int)param_3 < 0) {
    if ((int)param_3 <= (int)-uVar14) {
      if ((int)param_3 < (int)(-0x70 - uVar14)) {
        *param_1 = 0;
        param_1[1] = 0;
        param_1[2] = 0;
        param_1[3] = uVar12;
        return;
      }
      local_30 = 0;
      uStack_2c = 0;
      local_38 = 0;
      uStack_34 = 0;
      local_3c = local_78[0xb] & 0xffff | 0x10000;
      if ((int)uVar14 < 1) {
        local_3c = local_78[0xb] & 0xffff;
      }
      bVar3 = (byte)local_78[0xb];
      bVar4 = (byte)(local_78[0xb] >> 8);
      bVar5 = (byte)(local_78[0xb] >> 0x10);
      bVar2 = (byte)(local_78[0xb] >> 0x18);
      iVar17 = 1 - (param_3 + uVar14);
      if ((int)-param_3 < iVar17) {
        iVar17 = -param_3;
      }
      uVar14 = iVar17 - 1;
      iVar17 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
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
      uVar10 = (uVar14 & 0x7f) >> 5;
      uVar15 = uVar14 & 0x1f;
      uVar13 = uVar15 ^ 0x1f;
      uVar19 = local_78[uVar10 + 0xe] >> uVar15 | (local_78[uVar10 + 0xf] << 1) << uVar13;
      uVar11 = local_78[uVar10 + 0xd] >> uVar15 | (local_78[uVar10 + 0xe] << 1) << uVar13;
      uVar13 = (local_78[uVar10 + 0xd] << 1) << uVar13 | local_78[uVar10 + 0xc] >> uVar15;
      bVar1 = CARRY4(uVar11,(uint)(0xfffffffe < uVar13));
      uVar11 = uVar11 + (0xfffffffe < uVar13);
      uVar18 = uVar19 + bVar1;
      uVar15 = (local_78[uVar10 + 0xf] >> uVar15) + (uint)CARRY4(uVar19,(uint)bVar1);
      param_1[1] = uVar11 >> 1 | uVar18 * -0x80000000;
      bVar4 = (byte)local_78[0xd];
      bVar5 = (byte)(local_78[0xd] >> 8);
      bVar6 = (byte)(local_78[0xd] >> 0x10);
      bVar2 = (byte)(local_78[0xd] >> 0x18);
      bVar7 = (byte)local_78[0xc];
      bVar8 = (byte)(local_78[0xc] >> 8);
      bVar9 = (byte)(local_78[0xc] >> 0x10);
      bVar3 = (byte)(local_78[0xc] >> 0x18);
      uVar10 = LZCOUNT((uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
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
      if (local_78[0xc] != 0) {
        uVar10 = LZCOUNT((uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 | bVar7 >> 2 & 1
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
      bVar3 = (byte)local_78[0xe];
      bVar4 = (byte)(local_78[0xe] >> 8);
      bVar5 = (byte)(local_78[0xe] >> 0x10);
      bVar2 = (byte)(local_78[0xe] >> 0x18);
      if (local_78[0xe] != 0) {
        iVar17 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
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
      if (local_78[0xc] == 0 && local_78[0xd] == 0) {
        uVar10 = iVar17 + 0x40;
      }
      *param_1 = ((uint)((uVar11 & 1) != 0) << 0x1f | uVar13 + 1 >> 1) &
                 ~(uint)(uVar10 == (uVar14 & 0x7f));
      param_1[3] = uVar15 >> 1 | uVar12;
      param_1[2] = (uint)((uVar15 & 1) != 0) << 0x1f | uVar18 >> 1;
      return;
    }
    iVar17 = param_3 * 0x10000;
LAB_004090d0:
    uVar12 = local_78[0xb] + iVar17;
    *param_1 = local_78[0xc];
    param_1[1] = local_78[0xd];
LAB_004090d4:
    param_1[2] = local_78[0xe];
    param_1[3] = uVar12;
  }
  else {
    if ((int)(0x7ffe - uVar14) < (int)param_3) {
      uVar12 = uVar12 | 0x7fff0000;
      uVar10 = 0;
      *param_1 = 0;
      param_1[1] = 0;
    }
    else {
      if (0 < (int)(uVar14 + param_3)) {
        if (0 < (int)uVar14) {
          iVar17 = param_3 << 0x10;
          goto LAB_004090d0;
        }
        local_78[6] = 0;
        local_78[7] = 0;
        local_78[4] = 0;
        local_78[5] = 0;
        local_78[8] = local_78[0xc];
        local_78[9] = local_78[0xd];
        local_78[10] = local_78[0xe];
        iVar17 = -(1 - uVar14 >> 3 & 0xc);
        uVar15 = *(uint *)((int)local_78 + iVar17 + 0x28);
        iVar16 = *(int *)((int)local_78 + iVar17 + 0x2c);
        uVar10 = 1 - uVar14 & 0x1f;
        uVar11 = *(uint *)((int)local_78 + iVar17 + 0x20);
        uVar18 = *(uint *)((int)local_78 + iVar17 + 0x24);
        uVar13 = uVar10 ^ 0x1f;
        local_78[0xe] = (uVar18 >> 1) >> uVar13 | uVar15 << uVar10;
        *param_1 = uVar11 << uVar10;
        param_1[1] = (uVar11 >> 1) >> uVar13 | uVar18 << uVar10;
        uVar12 = (iVar16 << uVar10 | (uVar15 >> 1) >> uVar13) & 0xffff |
                 (uVar14 + param_3) * 0x10000 | uVar12;
        goto LAB_004090d4;
      }
      local_78[3] = local_78[0xb];
      local_78[0] = local_78[0xc];
      iVar17 = -(param_3 >> 3 & 0xc);
      local_78[1] = local_78[0xd];
      local_78[2] = local_78[0xe];
      uVar13 = param_3 & 0x1f;
      uVar15 = *(uint *)((int)local_78 + iVar17 + 8);
      iVar16 = *(int *)((int)local_78 + iVar17 + 0xc);
      uVar11 = uVar13 ^ 0x1f;
      uVar14 = *(uint *)((int)local_78 + iVar17);
      uVar18 = *(uint *)((int)local_78 + iVar17 + 4);
      uVar10 = uVar15 << uVar13 | (uVar18 >> 1) >> uVar11;
      *param_1 = uVar14 << uVar13;
      param_1[1] = uVar18 << uVar13 | (uVar14 >> 1) >> uVar11;
      uVar12 = iVar16 << uVar13 | (uVar15 >> 1) >> uVar11 | uVar12;
    }
    param_1[2] = uVar10;
    param_1[3] = uVar12;
  }
  return;
}

