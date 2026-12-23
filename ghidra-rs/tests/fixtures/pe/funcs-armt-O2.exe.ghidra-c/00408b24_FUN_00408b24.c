
void FUN_00408b24(uint *param_1,uint *param_2,uint param_3)

{
  ushort uVar1;
  byte bVar2;
  byte bVar3;
  ushort uVar4;
  byte bVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  byte bVar9;
  byte bVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  uint uVar16;
  uint uVar17;
  int iVar18;
  uint uVar19;
  uint uVar20;
  undefined8 uVar21;
  uint local_78 [13];
  uint uStack_44;
  undefined4 local_40;
  undefined4 uStack_3c;
  undefined4 local_38;
  undefined4 uStack_34;
  undefined4 local_30;
  undefined4 uStack_2c;
  
  local_78[0xc] = *param_2;
  uStack_44 = param_2[1];
  uVar1 = (ushort)param_2[2];
  local_78[2] = (uint)uVar1;
  if ((((~param_2[2] & 0x7fff) == 0) && (uStack_44 != 0x80000000 || local_78[0xc] != 0)) ||
     (uVar14 = param_2[2] & 0x7fff,
     0x7fff < uVar14 || uVar14 - 0x7fff < (uint)(0x7fffffff < uStack_44))) {
    uVar21 = *(undefined8 *)(param_2 + 2);
    *(undefined8 *)param_1 = *(undefined8 *)param_2;
    *(undefined8 *)(param_1 + 2) = uVar21;
    return;
  }
  uVar14 = uStack_44 << 1 | local_78[0xc] >> 0x1f;
  iVar15 = LZCOUNT(local_78[0xc] << 1) + 0x20;
  uVar4 = uVar1 & 0x8000;
  if (uVar14 != 0) {
    iVar15 = LZCOUNT(uVar14);
  }
  iVar15 = iVar15 + 0x40;
  uVar14 = (local_78[2] & 0x7fff) << 1 | uStack_44 >> 0x1f;
  if (uVar14 != 0) {
    iVar15 = LZCOUNT(uVar14) + 0x20;
  }
  uVar14 = local_78[2] & 0x7fff;
  if ((uVar1 & 0x7fff) == 0) {
    uVar14 = 0x40 - iVar15;
  }
  if ((int)param_3 < 0) {
    if ((int)param_3 <= (int)-uVar14) {
      if ((int)param_3 < (int)(-0x40 - uVar14)) {
        *(ushort *)(param_1 + 2) = uVar4;
        *param_1 = 0;
        param_1[1] = 0;
        return;
      }
      iVar15 = 1 - (param_3 + uVar14);
      local_30 = 0;
      uStack_2c = 0;
      local_38 = 0;
      uStack_34 = 0;
      local_40 = 0;
      uStack_3c = 0;
      if ((int)-param_3 < iVar15) {
        iVar15 = -param_3;
      }
      uVar19 = iVar15 - 1;
      uVar20 = (uVar19 & 0x7f) >> 5;
      uVar11 = local_78[uVar20 + 0xd];
      uVar12 = local_78[uVar20 + 0xe];
      uVar16 = local_78[uVar20 + 0xf];
      *(ushort *)(param_1 + 2) = uVar4;
      uVar14 = uVar19 & 0x1f;
      uVar17 = uVar14 ^ 0x1f;
      uVar13 = (uVar12 << 1) << uVar17 | uVar11 >> uVar14;
      uVar11 = local_78[uVar20 + 0xc] >> uVar14 | (uVar11 << 1) << uVar17;
      uVar20 = uVar13 + (0xfffffffe < uVar11);
      param_1[1] = uVar20 >> 1 |
                   ((uVar12 >> uVar14 | (uVar16 << 1) << uVar17) +
                   (uint)CARRY4(uVar13,(uint)(0xfffffffe < uVar11))) * -0x80000000;
      bVar5 = (byte)uStack_44;
      bVar6 = (byte)(uStack_44 >> 8);
      bVar7 = (byte)(uStack_44 >> 0x10);
      bVar2 = (byte)(uStack_44 >> 0x18);
      bVar8 = (byte)local_78[0xc];
      bVar9 = (byte)(local_78[0xc] >> 8);
      bVar10 = (byte)(local_78[0xc] >> 0x10);
      bVar3 = (byte)(local_78[0xc] >> 0x18);
      uVar14 = LZCOUNT((uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1)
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
      if (local_78[0xc] != 0) {
        uVar14 = LZCOUNT((uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 | bVar8 >> 2 & 1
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
      iVar18 = local_78[2] + 0x10000;
      iVar15 = LZCOUNT(param_1) + 0x20;
      bVar2 = (byte)iVar18;
      bVar3 = (byte)((uint)iVar18 >> 8);
      if (iVar18 != 0) {
        iVar15 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                                 bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                               bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                             bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                         (uint)(byte)((char)((uint)iVar18 >> 0x10) << 7) << 8);
      }
      if (uStack_44 == 0 && local_78[0xc] == 0) {
        uVar14 = iVar15 + 0x40;
      }
      *param_1 = ((uint)((uVar20 & 1) != 0) << 0x1f | uVar11 + 1 >> 1) &
                 ~(uint)((uVar19 & 0x7f) == (uVar14 & 0x7f));
      return;
    }
  }
  else {
    if ((int)(0x7ffe - uVar14) < (int)param_3) {
      *(ushort *)(param_1 + 2) = uVar1 | 0x7fff;
      *param_1 = 0;
      param_1[1] = 0x80000000;
      return;
    }
    if ((int)(uVar14 + param_3) < 1) {
      local_78[1] = uStack_44;
      local_78[0] = local_78[0xc];
      iVar15 = -(param_3 >> 3 & 0xc);
      uVar17 = *(uint *)((int)local_78 + iVar15);
      uVar11 = *(uint *)((int)local_78 + iVar15 + 4);
      uVar14 = param_3 & 0x1f;
      iVar15 = *(int *)((int)local_78 + iVar15 + 8);
      *param_1 = uVar17 << uVar14;
      param_1[1] = uVar11 << uVar14 | (uVar17 >> 1) >> (uVar14 ^ 0x1f);
      *(ushort *)(param_1 + 2) =
           uVar4 | (ushort)(iVar15 << uVar14) | (ushort)((uVar11 >> 1) >> (uVar14 ^ 0x1f));
      return;
    }
    if ((int)uVar14 < 1) {
      local_78[6] = 0;
      local_78[7] = 0;
      local_78[4] = 0;
      local_78[5] = 0;
      local_78[9] = uStack_44;
      local_78[8] = local_78[0xc];
      iVar15 = -(1 - uVar14 >> 3 & 0xc);
      uVar11 = *(uint *)((int)local_78 + iVar15 + 0x20);
      iVar15 = *(int *)((int)local_78 + iVar15 + 0x24);
      *(ushort *)(param_1 + 2) = uVar4 | (ushort)(uVar14 + param_3);
      uVar14 = 1 - uVar14 & 0x1f;
      *param_1 = uVar11 << uVar14;
      param_1[1] = iVar15 << uVar14 | (uVar11 >> 1) >> (uVar14 ^ 0x1f);
      return;
    }
  }
  *(ushort *)(param_1 + 2) = uVar1 + (short)param_3;
  *param_1 = local_78[0xc];
  param_1[1] = uStack_44;
  return;
}

