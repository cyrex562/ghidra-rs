
void ldexp__func_48(f128 x,i32 n)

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
  uint *in_r1;
  uint uVar14;
  uint in_r2;
  int iVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  int iVar22;
  uint uVar23;
  undefined8 uVar24;
  uint local_78 [15];
  uint local_3c;
  undefined4 local_38;
  undefined4 local_34;
  undefined4 local_30;
  undefined4 local_2c;
  
                    /* Unresolved local var: u128 mantissa_mask@[???]
                       Unresolved local var: i32 exponent@[???] */
  local_78[3] = in_r1[3];
  if ((~local_78[3] & 0x7fff0000) != 0) {
    local_78[0xc] = *in_r1;
    local_78[0xd] = in_r1[1];
    local_78[0xe] = in_r1[2];
    if ((local_78[3] & 0x7fffffff) < 0x7fff0001 &&
        (uint)(local_78[0xe] != 0 ||
              local_78[0xe] < (local_78[0xd] != 0 || local_78[0xd] < (local_78[0xc] != 0))) <=
        (local_78[3] & 0x7fffffff) + 0x80010000) {
      uVar18 = local_78[0xe] << 1 | local_78[0xd] >> 0x1f;
      uVar17 = local_78[3] << 1 | local_78[0xe] >> 0x1f;
      iVar22 = LZCOUNT(uVar18) + 0x20;
      if (uVar17 != 0) {
        iVar22 = LZCOUNT(uVar17);
      }
      uVar21 = local_78[0xd] << 1 | local_78[0xc] >> 0x1f;
      iVar15 = LZCOUNT(local_78[0xc] << 1) + 0x20;
      if (uVar21 != 0) {
        iVar15 = LZCOUNT(uVar21);
      }
      if (uVar18 == 0 && uVar17 == 0) {
        iVar22 = iVar15 + 0x40;
      }
      uVar18 = (local_78[3] & 0x7fffffff) >> 0x10;
      uVar17 = local_78[3] & 0x80000000;
      if ((local_78[3] & 0x7fffffff) >> 0x10 == 0) {
        uVar18 = 0xf - iVar22;
      }
      if ((int)in_r2 < 0) {
        if ((int)in_r2 <= (int)-uVar18) {
                    /* Unresolved local var: u128 result@[???]
                       Unresolved local var: u7 shift@[???]
                       Unresolved local var: bool exact_tie@[???] */
          if ((int)in_r2 < (int)(-0x70 - uVar18)) {
            *(undefined4 *)n = 0;
            *(undefined4 *)(n + 4) = 0;
            *(undefined4 *)(n + 8) = 0;
            *(uint *)(n + 0xc) = uVar17;
            return;
          }
          local_2c = 0;
          local_30 = 0;
          local_34 = 0;
          local_38 = 0;
          local_3c = local_78[3] & 0xffff | 0x10000;
          if ((int)uVar18 < 1) {
            local_3c = local_78[3] & 0xffff;
          }
          iVar22 = 1 - (in_r2 + uVar18);
          if ((int)-in_r2 < iVar22) {
            iVar22 = -in_r2;
          }
          uVar14 = iVar22 - 1;
          uVar18 = (uVar14 & 0x7f) >> 5;
          uVar16 = uVar14 & 0x1f;
          uVar21 = uVar16 ^ 0x1f;
          uVar23 = local_78[uVar18 + 0xe] >> uVar16 | (local_78[uVar18 + 0xf] << 1) << uVar21;
          uVar20 = local_78[uVar18 + 0xd] >> uVar16 | (local_78[uVar18 + 0xe] << 1) << uVar21;
          uVar21 = local_78[uVar18 + 0xc] >> uVar16 | (local_78[uVar18 + 0xd] << 1) << uVar21;
          bVar5 = (byte)local_78[3];
          bVar6 = (byte)(local_78[3] >> 8);
          bVar7 = (byte)(local_78[3] >> 0x10);
          bVar2 = (byte)(local_78[3] >> 0x18);
          bVar1 = CARRY4(uVar20,(uint)(0xfffffffe < uVar21));
          uVar20 = uVar20 + (0xfffffffe < uVar21);
          uVar19 = uVar23 + bVar1;
          uVar16 = (local_78[uVar18 + 0xf] >> uVar16) + (uint)CARRY4(uVar23,(uint)bVar1);
          *(uint *)(n + 4) = uVar20 >> 1 | uVar19 * -0x80000000;
          bVar8 = (byte)local_78[0xd];
          bVar9 = (byte)(local_78[0xd] >> 8);
          bVar10 = (byte)(local_78[0xd] >> 0x10);
          bVar3 = (byte)(local_78[0xd] >> 0x18);
          bVar11 = (byte)local_78[0xc];
          bVar12 = (byte)(local_78[0xc] >> 8);
          bVar13 = (byte)(local_78[0xc] >> 0x10);
          bVar4 = (byte)(local_78[0xc] >> 0x18);
          uVar18 = LZCOUNT((uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 |
                                            bVar8 >> 2 & 1) << 1 | bVar8 >> 3 & 1) << 1 |
                                          bVar8 >> 4 & 1) << 1 | bVar8 >> 5 & 1) << 1 |
                                        bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 0x18 |
                           (uint)(byte)((((((((bVar9 & 1) << 1 | bVar9 >> 1 & 1) << 1 |
                                            bVar9 >> 2 & 1) << 1 | bVar9 >> 3 & 1) << 1 |
                                          bVar9 >> 4 & 1) << 1 | bVar9 >> 5 & 1) << 1 |
                                        bVar9 >> 6 & 1) << 1 | bVar9 >> 7) << 0x10 |
                           (uint)(byte)((((((((bVar10 & 1) << 1 | bVar10 >> 1 & 1) << 1 |
                                            bVar10 >> 2 & 1) << 1 | bVar10 >> 3 & 1) << 1 |
                                          bVar10 >> 4 & 1) << 1 | bVar10 >> 5 & 1) << 1 |
                                        bVar10 >> 6 & 1) << 1 | bVar10 >> 7) << 8 |
                           (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                            bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                          bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                        bVar3 >> 6 & 1) << 1 | bVar3 >> 7)) + 0x20;
          if (local_78[0xc] != 0) {
            uVar18 = LZCOUNT((uint)(byte)((((((((bVar11 & 1) << 1 | bVar11 >> 1 & 1) << 1 |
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
                             (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                              bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                            bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                          bVar4 >> 6 & 1) << 1 | bVar4 >> 7));
          }
          iVar22 = LZCOUNT((uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                            bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                          bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                        bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 0x18 |
                           (uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 |
                                            bVar6 >> 2 & 1) << 1 | bVar6 >> 3 & 1) << 1 |
                                          bVar6 >> 4 & 1) << 1 | bVar6 >> 5 & 1) << 1 |
                                        bVar6 >> 6 & 1) << 1 | bVar6 >> 7) << 0x10 |
                           (uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 |
                                            bVar7 >> 2 & 1) << 1 | bVar7 >> 3 & 1) << 1 |
                                          bVar7 >> 4 & 1) << 1 | bVar7 >> 5 & 1) << 1 |
                                        bVar7 >> 6 & 1) << 1 | bVar7 >> 7) << 8 |
                           (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                            bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                          bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                        bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) + 0x20;
          bVar3 = (byte)local_78[0xe];
          bVar4 = (byte)(local_78[0xe] >> 8);
          bVar5 = (byte)(local_78[0xe] >> 0x10);
          bVar2 = (byte)(local_78[0xe] >> 0x18);
          if (local_78[0xe] != 0) {
            iVar22 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                              bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                            bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                          bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x18 |
                             (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                              bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                            bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                          bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                             (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                              bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                            bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                          bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8 |
                             (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                              bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                            bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                          bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
          }
          if (local_78[0xc] == 0 && local_78[0xd] == 0) {
            uVar18 = iVar22 + 0x40;
          }
          *(uint *)n = ((uint)((byte)uVar20 & 1) << 0x1f | uVar21 + 1 >> 1) &
                       ~(uint)(uVar18 == (uVar14 & 0x7f));
          *(uint *)(n + 0xc) = uVar16 >> 1 | uVar17;
          *(uint *)(n + 8) = (uint)((byte)uVar16 & 1) << 0x1f | uVar19 >> 1;
          return;
        }
      }
      else {
        if ((int)(0x7ffe - uVar18) < (int)in_r2) {
          *(undefined4 *)n = 0;
          *(undefined4 *)(n + 4) = 0;
          *(undefined4 *)(n + 8) = 0;
          *(uint *)(n + 0xc) = uVar17 | 0x7fff0000;
          return;
        }
        if ((int)(uVar18 + in_r2) < 1) {
          local_78[0] = local_78[0xc];
          local_78[1] = local_78[0xd];
          local_78[2] = local_78[0xe];
          uVar21 = in_r2 & 0x1f;
          iVar22 = -(in_r2 >> 3 & 0xc);
          uVar18 = *(uint *)((int)local_78 + iVar22);
          uVar16 = uVar21 ^ 0x1f;
          uVar14 = *(uint *)((int)local_78 + iVar22 + 4);
          uVar20 = *(uint *)((int)local_78 + iVar22 + 8);
          iVar22 = *(int *)((int)local_78 + iVar22 + 0xc);
          *(uint *)(n + 4) = uVar14 << uVar21 | (uVar18 >> 1) >> uVar16;
          *(uint *)(n + 8) = uVar20 << uVar21 | (uVar14 >> 1) >> uVar16;
          *(uint *)n = uVar18 << uVar21;
          *(uint *)(n + 0xc) = iVar22 << uVar21 | (uVar20 >> 1) >> uVar16 | uVar17;
          return;
        }
        if ((int)uVar18 < 1) {
                    /* Unresolved local var: u128 result@[???] */
          local_78[8] = local_78[0xc];
          local_78[7] = 0;
          local_78[6] = 0;
          local_78[5] = 0;
          local_78[4] = 0;
          local_78[10] = local_78[0xe];
          local_78[9] = local_78[0xd];
          local_78[0xb] = local_78[3];
          uVar21 = 1 - uVar18 & 0x1f;
          uVar20 = uVar21 ^ 0x1f;
          iVar22 = -(1 - uVar18 >> 3 & 0xc);
          uVar14 = *(uint *)((int)local_78 + iVar22 + 0x20);
          uVar16 = *(uint *)((int)local_78 + iVar22 + 0x24);
          uVar23 = *(uint *)((int)local_78 + iVar22 + 0x28);
          iVar22 = *(int *)((int)local_78 + iVar22 + 0x2c);
          *(uint *)(n + 4) = uVar16 << uVar21 | (uVar14 >> 1) >> uVar20;
          *(uint *)(n + 8) = uVar23 << uVar21 | (uVar16 >> 1) >> uVar20;
          *(uint *)n = uVar14 << uVar21;
          *(uint *)(n + 0xc) =
               ((iVar22 << uVar21 | (uVar23 >> 1) >> uVar20) & 0xffff) + (uVar18 + in_r2) * 0x10000
               | uVar17;
          return;
        }
      }
      *(uint *)(n + 8) = local_78[0xe];
      *(uint *)n = local_78[0xc];
      *(uint *)(n + 4) = local_78[0xd];
      *(uint *)(n + 0xc) = local_78[3] + in_r2 * 0x10000;
      return;
    }
  }
  uVar24 = *(undefined8 *)(in_r1 + 2);
  *(undefined8 *)n = *(undefined8 *)in_r1;
  *(undefined8 *)(n + 8) = uVar24;
  return;
}

