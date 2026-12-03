
void ldexp__func_51(f80 x,i32 n)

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
  uint *in_r1;
  uint uVar11;
  uint in_r2;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  undefined8 uVar21;
  uint local_78 [13];
  uint local_44;
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  undefined4 local_34;
  undefined4 local_30;
  undefined4 local_2c;
  
                    /* Unresolved local var: u80 mantissa_mask@[???]
                       Unresolved local var: i32 exponent@[???] */
  uVar11 = in_r1[2];
  uVar1 = (ushort)uVar11;
  local_78[2] = (uint)uVar1;
  local_78[0xc] = *in_r1;
  local_44 = in_r1[1];
                    /* Unresolved local var: u80 remove_sign@[???] */
  if ((((~in_r1[2] & 0x7fff) == 0) && (local_78[0xc] != 0 || local_44 != 0x80000000)) ||
     (uVar14 = in_r1[2] & 0x7fff, 0x7fff < uVar14 || uVar14 - 0x7fff < (uint)(0x7fffffff < local_44)
     )) {
    uVar21 = *(undefined8 *)(in_r1 + 2);
    *(undefined8 *)n = *(undefined8 *)in_r1;
    *(undefined8 *)(n + 8) = uVar21;
    return;
  }
  uVar14 = local_44 << 1 | local_78[0xc] >> 0x1f;
  iVar15 = LZCOUNT(local_78[0xc] << 1) + 0x20;
  uVar4 = uVar1 & 0x8000;
  if (uVar14 != 0) {
    iVar15 = LZCOUNT(uVar14);
  }
  iVar15 = iVar15 + 0x40;
  uVar14 = (local_78[2] & 0x7fff) << 1 | local_44 >> 0x1f;
  if (uVar14 != 0) {
    iVar15 = LZCOUNT(uVar14) + 0x20;
  }
  uVar14 = local_78[2] & 0x7fff;
  if ((uVar1 & 0x7fff) == 0) {
    uVar14 = 0x40 - iVar15;
  }
  if ((int)in_r2 < 0) {
    if ((int)in_r2 <= (int)-uVar14) {
                    /* Unresolved local var: u80 result@[???]
                       Unresolved local var: u7 shift@[???]
                       Unresolved local var: bool exact_tie@[???] */
      if ((int)in_r2 < (int)(-0x40 - uVar14)) {
        *(ushort *)(n + 8) = uVar4;
        *(undefined4 *)n = 0;
        *(undefined4 *)(n + 4) = 0;
        return;
      }
      iVar15 = 1 - (in_r2 + uVar14);
      local_2c = 0;
      if ((int)-in_r2 < iVar15) {
        iVar15 = -in_r2;
      }
      uVar19 = iVar15 - 1;
      local_30 = 0;
      local_34 = 0;
      uVar20 = uVar19 & 0x1f;
      local_38 = 0;
      local_3c = 0;
      local_40 = 0;
      uVar12 = (uVar19 & 0x7f) >> 5;
      uVar14 = local_78[uVar12 + 0xf];
      uVar18 = local_78[uVar12 + 0xd];
      uVar16 = local_78[uVar12 + 0xe];
      uVar17 = uVar20 ^ 0x1f;
      *(ushort *)(n + 8) = uVar4;
      uVar13 = uVar18 >> uVar20 | (uVar16 << 1) << uVar17;
      uVar18 = local_78[uVar12 + 0xc] >> uVar20 | (uVar18 << 1) << uVar17;
      uVar12 = uVar13 + (0xfffffffe < uVar18);
      *(uint *)(n + 4) =
           uVar12 >> 1 |
           ((uVar16 >> uVar20 | (uVar14 << 1) << uVar17) +
           (uint)CARRY4(uVar13,(uint)(0xfffffffe < uVar18))) * -0x80000000;
      bVar5 = (byte)local_44;
      bVar6 = (byte)(local_44 >> 8);
      bVar7 = (byte)(local_44 >> 0x10);
      bVar2 = (byte)(local_44 >> 0x18);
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
      iVar15 = LZCOUNT(n) + 0x20;
      bVar2 = (byte)uVar11;
      bVar3 = (byte)(uVar11 >> 8);
      if ((local_78[2] | 0x10000) != 0) {
        iVar15 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                                 bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                               bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                             bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 | 0x8000);
      }
      if (local_78[0xc] == 0 && local_44 == 0) {
        uVar14 = iVar15 + 0x40;
      }
      *(uint *)n = ((uint)((byte)uVar12 & 1) << 0x1f | uVar18 + 1 >> 1) &
                   ~(uint)((uVar19 & 0x7f) == (uVar14 & 0x7f));
      return;
    }
  }
  else {
    if ((int)(0x7ffe - uVar14) < (int)in_r2) {
      *(undefined4 *)n = 0;
      *(undefined4 *)(n + 4) = 0x80000000;
      *(ushort *)(n + 8) = uVar1 | 0x7fff;
      return;
    }
    if ((int)(uVar14 + in_r2) < 1) {
      local_78[1] = local_44;
      local_78[0] = local_78[0xc];
      uVar14 = in_r2 & 0x1f;
      iVar15 = -(in_r2 >> 3 & 0xc);
      uVar11 = *(uint *)((int)local_78 + iVar15);
      uVar13 = *(uint *)((int)local_78 + iVar15 + 4);
      iVar15 = *(int *)((int)local_78 + iVar15 + 8);
      *(uint *)n = uVar11 << uVar14;
      *(uint *)(n + 4) = uVar13 << uVar14 | (uVar11 >> 1) >> (uVar14 ^ 0x1f);
      *(ushort *)(n + 8) =
           (ushort)(iVar15 << uVar14) | (ushort)((uVar13 >> 1) >> (uVar14 ^ 0x1f)) | uVar4;
      return;
    }
    if ((int)uVar14 < 1) {
                    /* Unresolved local var: u80 result@[???] */
      local_78[9] = local_44;
      local_78[8] = local_78[0xc];
      local_78[7] = 0;
      uVar11 = 1 - uVar14 & 0x1f;
      local_78[6] = 0;
      local_78[5] = 0;
      local_78[4] = 0;
      iVar15 = -(1 - uVar14 >> 3 & 0xc);
      uVar13 = *(uint *)((int)local_78 + iVar15 + 0x20);
      *(ushort *)(n + 8) = (ushort)(uVar14 + in_r2) | uVar4;
      iVar15 = *(int *)((int)local_78 + iVar15 + 0x24);
      *(uint *)n = uVar13 << uVar11;
      *(uint *)(n + 4) = iVar15 << uVar11 | (uVar13 >> 1) >> (uVar11 ^ 0x1f);
      return;
    }
  }
  *(uint *)n = local_78[0xc];
  *(ushort *)(n + 8) = uVar1 + (short)in_r2;
  *(uint *)(n + 4) = local_44;
  return;
}

