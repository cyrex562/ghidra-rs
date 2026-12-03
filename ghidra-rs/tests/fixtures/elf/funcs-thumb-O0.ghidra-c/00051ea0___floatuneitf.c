
void __floatuneitf(u8 *a,usize bits)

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
  ushort *puVar10;
  uint in_r2;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  int iVar18;
  int *piVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  f128 in_q0;
  ulonglong uVar26;
  undefined1 auVar27 [16];
  undefined1 auVar28 [16];
  uint local_120 [7];
  uint local_104;
  undefined4 local_100;
  undefined4 local_fc;
  undefined4 local_f8;
  undefined4 local_f4;
  undefined4 local_f0;
  undefined4 local_ec;
  undefined4 local_e8;
  undefined4 local_e4;
  int iStack_e0;
  uint local_dc [32];
  int iStack_5c;
  undefined4 local_58;
  undefined4 local_54;
  undefined4 local_50;
  undefined4 local_4c;
  uint local_48;
  uint local_44;
  uint local_40;
  int local_3c;
  uint local_38;
  uint local_34;
  uint local_30;
  int iStack_2c;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (in_r2 == 0) {
    uVar11 = 1;
  }
  else {
    uVar11 = 1 << (0x20U - LZCOUNT(((in_r2 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar11) {
      uVar11 = 8;
    }
  }
  uVar20 = (in_r2 & 0xffff) >> 3;
  if ((in_r2 & 7) != 0) {
    uVar20 = uVar20 + 1;
  }
  uVar25 = (uVar20 + uVar11) - 1 & -uVar11;
  uVar20 = 0;
  uVar23 = uVar25 & 0xffff;
  uVar11 = uVar23 >> 2;
                    /* Unresolved local var: usize clrsb@[???]
                       Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  iVar18 = 0;
  uVar12 = 0;
  uVar15 = 0;
  switch(uVar11) {
  case 0:
    goto switchD_00051f40_caseD_0;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: u32 int@[???] */
    iStack_e0 = *(int *)bits;
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u6 exp@[???] */
    if (iStack_e0 != 0) {
                    /* Unresolved local var: u7 shift_amt@[???] */
      uVar11 = 0x70 - (LZCOUNT(iStack_e0) ^ 0x1fU);
      local_dc[2] = 0;
      uVar23 = uVar11 & 0x1f;
      local_dc[1] = 0;
      local_dc[0] = 0;
      iVar18 = -(uVar11 >> 3 & 0xc);
      local_e4 = 0;
      local_e8 = 0;
      local_ec = 0;
      local_f0 = 0;
      uVar11 = *(uint *)((int)local_dc + iVar18 + 4);
      uVar20 = uVar11 << uVar23 | (*(uint *)((int)local_dc + iVar18) >> 1) >> (uVar23 ^ 0x1f);
      uVar15 = 0;
      iVar18 = ((*(int *)((int)local_dc + iVar18 + 8) << uVar23 | (uVar11 >> 1) >> (uVar23 ^ 0x1f))
               ^ 0x10000) + (LZCOUNT(iStack_e0) ^ 0x1fU) * 0x10000 + 0x3fff0000;
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u128 int@[???]
                       Unresolved local var: u64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u96 int@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u8 exp@[???] */
    }
    goto switchD_00051f40_caseD_0;
  case 2:
    local_dc[0xb] = *(undefined4 *)bits;
    local_dc[0xc] = *(undefined4 *)(bits + 4);
    auVar27 = VectorCopyLong(*(undefined8 *)bits,4,1);
    auVar28._8_8_ = DAT_00052468;
    auVar28._0_8_ = DAT_00052460;
    auVar28 = VectorShiftLeft(auVar27,auVar28,8,1);
    uVar26 = auVar28._0_8_ | auVar28._8_8_;
    local_dc[8] = (uint)(uVar26 >> 0x20);
    local_dc[7] = (uint)uVar26;
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u7 exp@[???] */
    if (local_dc[7] == 0 && local_dc[8] == 0) {
LAB_000522c0:
      uVar20 = 0;
      uVar12 = 0;
      goto switchD_00051f40_caseD_0;
    }
                    /* Unresolved local var: u7 shift_amt@[???] */
    uVar11 = LZCOUNT(local_dc[7]) + 0x20;
    if (local_dc[8] != 0) {
      uVar11 = LZCOUNT(local_dc[8]);
    }
    uVar25 = 0x70 - (uVar11 ^ 0x3f);
    local_dc[10] = 0;
    local_dc[9] = 0;
    local_dc[6] = 0;
    local_dc[5] = 0;
    local_dc[4] = 0;
    local_dc[3] = 0;
    iVar18 = -(uVar25 >> 3 & 0xc);
    uVar12 = *(uint *)((int)local_dc + iVar18 + 0x1c);
    uVar20 = *(uint *)((int)local_dc + iVar18 + 0x20);
    uVar22 = *(uint *)((int)local_dc + iVar18 + 0x24);
    uVar25 = uVar25 & 0x1f;
    uVar23 = uVar25 ^ 0x1f;
    uVar15 = uVar20 << uVar25 | (uVar12 >> 1) >> uVar23;
    uVar20 = uVar22 << uVar25 | (uVar20 >> 1) >> uVar23;
    uVar12 = uVar12 << uVar25;
    iVar18 = ((*(int *)((int)local_dc + iVar18 + 0x28) << uVar25 | (uVar22 >> 1) >> uVar23) ^
             0x10000) + (uVar11 ^ 0x3f) * 0x10000;
    break;
  case 3:
    local_dc[0x11] = *(uint *)bits;
    local_dc[0x12] = *(int *)(bits + 4);
    local_dc[0x13] = *(int *)(bits + 8);
                    /* Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u8 exp@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 result@[???] */
    if ((local_dc[0x11] == 0 && local_dc[0x13] == 0) && local_dc[0x12] == 0) goto LAB_000522c0;
                    /* Unresolved local var: u7 shift_amt@[???] */
    iVar18 = LZCOUNT(local_dc[0x11]) + 0x20;
    if (local_dc[0x12] != 0) {
      iVar18 = LZCOUNT(local_dc[0x12]);
    }
    uVar11 = iVar18 + 0x40;
    if (local_dc[0x13] != 0) {
      uVar11 = LZCOUNT(local_dc[0x13]) + 0x20;
    }
    local_dc[0x14] = 0;
    local_dc[0x10] = 0;
    uVar25 = 0x70 - (uVar11 ^ 0x7f);
    local_dc[0xf] = 0;
    local_dc[0xe] = 0;
    local_dc[0xd] = 0;
    iVar18 = -(uVar25 >> 3 & 0xc);
    uVar12 = *(uint *)((int)local_dc + iVar18 + 0x44);
    uVar20 = *(uint *)((int)local_dc + iVar18 + 0x48);
    uVar22 = *(uint *)((int)local_dc + iVar18 + 0x4c);
    uVar25 = uVar25 & 0x1f;
    uVar23 = uVar25 ^ 0x1f;
    uVar15 = uVar20 << uVar25 | (uVar12 >> 1) >> uVar23;
    uVar20 = uVar22 << uVar25 | (uVar20 >> 1) >> uVar23;
    uVar12 = uVar12 << uVar25;
    iVar18 = ((*(int *)((int)local_dc + iVar18 + 0x50) << uVar25 | (uVar22 >> 1) >> uVar23) ^
             0x10000) + (uVar11 ^ 0x7f) * 0x10000;
    break;
  case 4:
    local_dc[0x1d] = *(uint *)bits;
    local_dc[0x1e] = *(int *)(bits + 4);
    local_dc[0x1f] = *(int *)(bits + 8);
    iStack_5c = *(int *)(bits + 0xc);
    if ((local_dc[0x1d] == 0 && local_dc[0x1f] == 0) && (local_dc[0x1e] == 0 && iStack_5c == 0)) {
      uVar20 = 0;
      iVar18 = 0;
      uVar12 = 0;
      goto switchD_00051f40_caseD_0;
    }
    uVar11 = LZCOUNT(local_dc[0x1f]) + 0x20;
    if (iStack_5c != 0) {
      uVar11 = LZCOUNT(iStack_5c);
    }
    iVar18 = LZCOUNT(local_dc[0x1d]) + 0x20;
    if (local_dc[0x1e] != 0) {
      iVar18 = LZCOUNT(local_dc[0x1e]);
    }
    if (local_dc[0x1f] == 0 && iStack_5c == 0) {
      uVar11 = iVar18 + 0x40;
    }
    uVar23 = uVar11 ^ 0x7f;
    if (uVar23 < 0x71) {
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_dc[0x19] = local_dc[0x1d];
      local_dc[0x18] = 0;
      local_dc[0x17] = 0;
      local_dc[0x16] = 0;
      local_dc[0x15] = 0;
      local_dc[0x1a] = local_dc[0x1e];
      local_dc[0x1b] = local_dc[0x1f];
      local_dc[0x1c] = iStack_5c;
      uVar11 = 0x70 - uVar23 & 0x1f;
      uVar22 = uVar11 ^ 0x1f;
      iVar18 = -(0x70 - uVar23 >> 3 & 0xc);
      uVar12 = *(uint *)((int)local_dc + iVar18 + 100);
      uVar20 = *(uint *)((int)local_dc + iVar18 + 0x68);
      uVar25 = *(uint *)((int)local_dc + iVar18 + 0x6c);
      uVar15 = uVar20 << uVar11 | (uVar12 >> 1) >> uVar22;
      uVar20 = uVar25 << uVar11 | (uVar20 >> 1) >> uVar22;
      uVar13 = (*(int *)((int)local_dc + iVar18 + 0x70) << uVar11 | (uVar25 >> 1) >> uVar22) ^
               0x10000;
      uVar12 = uVar12 << uVar11;
    }
    else {
                    /* Unresolved local var: bool exact_tie@[???] */
      uVar11 = 0xe - uVar11;
      local_4c = 0;
      local_50 = 0;
      local_54 = 0;
      local_58 = 0;
      uVar20 = (uVar11 & 0x7f) >> 5;
      uVar12 = uVar11 & 0x1f;
      uVar22 = uVar12 ^ 0x1f;
      uVar15 = local_dc[uVar20 + 0x1f] >> uVar12 | (local_dc[uVar20 + 0x20] << 1) << uVar22;
      uVar25 = local_dc[uVar20 + 0x1e] >> uVar12 | (local_dc[uVar20 + 0x1f] << 1) << uVar22;
      uVar24 = local_dc[uVar20 + 0x1d] >> uVar12 | (local_dc[uVar20 + 0x1e] << 1) << uVar22;
      bVar1 = CARRY4(uVar25,(uint)(0xfffffffe < uVar24));
      uVar25 = uVar25 + (0xfffffffe < uVar24);
      uVar22 = uVar15 + bVar1;
      bVar2 = (byte)local_dc[0x1e];
      bVar4 = (byte)(local_dc[0x1e] >> 8);
      bVar5 = (byte)(local_dc[0x1e] >> 0x10);
      bVar3 = (byte)(local_dc[0x1e] >> 0x18);
      uVar20 = (local_dc[uVar20 + 0x20] >> uVar12 ^ 0x20000) + (uint)CARRY4(uVar15,(uint)bVar1);
      uVar15 = uVar25 >> 1 | uVar22 * -0x80000000;
      uVar12 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1)
                                        << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                     bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                               bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                             bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                           bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1)
                                        << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                     bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8
                       | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
                                          ) << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7)) +
               0x20;
      bVar2 = (byte)local_dc[0x1d];
      bVar4 = (byte)(local_dc[0x1d] >> 8);
      bVar5 = (byte)(local_dc[0x1d] >> 0x10);
      bVar3 = (byte)(local_dc[0x1d] >> 0x18);
      if (local_dc[0x1d] != 0) {
        uVar12 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                                 bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                               bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                             bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1
                                          ) << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                       bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) <<
                         8 | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                              bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                            bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                          bVar3 >> 6 & 1) << 1 | bVar3 >> 7));
      }
      bVar4 = (byte)iStack_5c;
      bVar5 = (byte)((uint)iStack_5c >> 8);
      bVar6 = (byte)((uint)iStack_5c >> 0x10);
      bVar3 = (byte)((uint)iStack_5c >> 0x18);
      bVar7 = (byte)local_dc[0x1f];
      bVar8 = (byte)(local_dc[0x1f] >> 8);
      bVar9 = (byte)(local_dc[0x1f] >> 0x10);
      bVar2 = (byte)(local_dc[0x1f] >> 0x18);
      iVar18 = LZCOUNT((uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                        << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                     bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                               bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                             bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                           bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1)
                                        << 1 | bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 |
                                     bVar6 >> 5 & 1) << 1 | bVar6 >> 6 & 1) << 1 | bVar6 >> 7) << 8
                       | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
                                          ) << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7)) +
               0x20;
      if (local_dc[0x1f] != 0) {
        iVar18 = LZCOUNT((uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 | bVar7 >> 2 & 1
                                          ) << 1 | bVar7 >> 3 & 1) << 1 | bVar7 >> 4 & 1) << 1 |
                                       bVar7 >> 5 & 1) << 1 | bVar7 >> 6 & 1) << 1 | bVar7 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 |
                                                 bVar8 >> 2 & 1) << 1 | bVar8 >> 3 & 1) << 1 |
                                               bVar8 >> 4 & 1) << 1 | bVar8 >> 5 & 1) << 1 |
                                             bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar9 & 1) << 1 | bVar9 >> 1 & 1) << 1 | bVar9 >> 2 & 1
                                          ) << 1 | bVar9 >> 3 & 1) << 1 | bVar9 >> 4 & 1) << 1 |
                                       bVar9 >> 5 & 1) << 1 | bVar9 >> 6 & 1) << 1 | bVar9 >> 7) <<
                         8 | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                              bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                            bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                          bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
      }
      if (local_dc[0x1d] == 0 && local_dc[0x1e] == 0) {
        uVar12 = iVar18 + 0x40;
      }
      uVar13 = uVar20 >> 1;
      uVar20 = (uint)((byte)uVar20 & 1) << 0x1f | uVar22 >> 1;
      uVar12 = ((uint)((byte)uVar25 & 1) << 0x1f | uVar24 + 1 >> 1) &
               ~(uint)(uVar12 == (uVar11 & 0x7f));
    }
    iVar18 = uVar13 + uVar23 * 0x10000;
    break;
  default:
                    /* Unresolved local var: usize clsb@[???] */
    iVar18 = 0;
    if ((uVar25 & 0xffff) != 0) {
      piVar19 = (int *)(uVar23 + bits);
      iVar18 = 0;
      do {
        uVar11 = uVar11 - 1;
        piVar19 = piVar19 + -1;
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
        iVar18 = LZCOUNT(*piVar19) + iVar18;
        if (*piVar19 != 0) break;
      } while (uVar11 != 0);
    }
    uVar11 = uVar23 * 8 - iVar18;
    if (0x72 < uVar11) {
      uVar20 = uVar11 - 0x73;
    }
    uVar11 = uVar20 >> 5;
    if (uVar11 != 0) {
      iVar18 = uVar11 << 2;
      piVar19 = (int *)bits;
      do {
        if (*piVar19 != 0) {
          uVar11 = 1;
          goto LAB_000522e0;
        }
        iVar18 = iVar18 + -4;
        piVar19 = piVar19 + 1;
      } while (iVar18 != 0);
    }
    uVar11 = (uint)((*(uint *)(bits + uVar11 * 4) & ~(-1 << (uVar20 & 0x1f))) != 0);
LAB_000522e0:
    if ((uVar25 & 0xffff) == 0) {
      bits = 1;
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u3 bit_shift@[???] */
                    /* Unresolved local var: u120 little_val@[???] */
    puVar10 = (ushort *)(bits + (uVar20 >> 3));
    uVar12 = *(uint *)(puVar10 + 1) >> 0x10 | *(uint *)(puVar10 + 3) << 0x10;
    uVar15 = *(uint *)(puVar10 + 5) << 0x10 | *(uint *)(puVar10 + 3) >> 0x10;
    uVar25 = uVar20 & 7;
    uVar22 = uVar12 >> uVar25 | (uVar15 << 1) << (~uVar25 & 0x1f);
    uVar24 = ((uint)*puVar10 | *(uint *)(puVar10 + 1) << 0x10) >> uVar25 |
             (uVar12 << 1) << (uVar25 ^ 0x1f);
    uVar23 = (uint)(byte)puVar10[7] << 0x10 | *(uint *)(puVar10 + 5) >> 0x10;
    uVar12 = uVar23 >> uVar25;
    uVar15 = uVar15 >> uVar25 | (uVar23 << 1) << (uVar25 ^ 0x1f);
    if (5 < uVar25) {
                    /* Unresolved local var: u7 tail_bits@[???]
                       Unresolved local var: u115 tail_truncated@[???] */
      uVar12 = uVar12 | (uint)*(byte *)((int)puVar10 + 0xf) << (0x73 - (uVar20 + 3 & 7) & 0x1f);
    }
    uVar12 = uVar12 & 0x7ffff;
    uVar11 = uVar24 | uVar11;
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((uVar11 == 0 && uVar15 == 0) && (uVar22 == 0 && uVar12 == 0)) {
      local_40 = 0;
      local_3c = 0;
      local_48 = 0;
      local_44 = 0;
    }
    else {
      uVar20 = LZCOUNT(uVar15) + 0x20;
      if (uVar12 != 0) {
        uVar20 = LZCOUNT(uVar12);
      }
      iVar18 = LZCOUNT(uVar11) + 0x20;
      if (uVar22 != 0) {
        iVar18 = LZCOUNT(uVar22);
      }
      if (uVar15 == 0 && uVar12 == 0) {
        uVar20 = iVar18 + 0x40;
      }
      uVar23 = uVar20 ^ 0x7f;
      if (uVar23 < 0x71) {
                    /* Unresolved local var: u7 shift_amt@[???] */
        local_120[0] = uVar11;
        local_120[1] = uVar22;
        local_120[2] = uVar15;
        local_48 = 0x70 - uVar23 & 0x1f;
        local_120[3] = uVar12;
        uVar12 = local_48 ^ 0x1f;
        iVar18 = -(0x70 - uVar23 >> 3 & 0xc);
        uVar11 = *(uint *)((int)local_120 + iVar18 + 4);
        uVar20 = *(uint *)((int)local_120 + iVar18 + 8);
        local_44 = uVar11 << local_48 | (*(uint *)((int)local_120 + iVar18) >> 1) >> uVar12;
        local_40 = uVar20 << local_48 | (uVar11 >> 1) >> uVar12;
        uVar11 = (*(int *)((int)local_120 + iVar18 + 0xc) << local_48 | (uVar20 >> 1) >> uVar12) ^
                 0x10000;
        local_48 = *(uint *)((int)local_120 + iVar18) << local_48;
      }
      else {
                    /* Unresolved local var: bool exact_tie@[???] */
        uVar20 = 0xe - uVar20;
        local_f4 = 0;
        local_f8 = 0;
        local_fc = 0;
        local_100 = 0;
        local_120[4] = uVar11;
        local_120[5] = uVar22;
        local_120[6] = uVar15;
        local_104 = uVar12;
        uVar13 = (uVar20 & 0x7f) >> 5;
        uVar14 = uVar20 & 0x1f;
        uVar25 = uVar14 ^ 0x1f;
        uVar16 = local_120[uVar13 + 6] >> uVar14 | (local_120[uVar13 + 7] << 1) << uVar25;
        uVar17 = local_120[uVar13 + 5] >> uVar14 | (local_120[uVar13 + 6] << 1) << uVar25;
        uVar25 = local_120[uVar13 + 4] >> uVar14 | (local_120[uVar13 + 5] << 1) << uVar25;
        bVar1 = CARRY4(uVar17,(uint)(0xfffffffe < uVar25));
        uVar17 = uVar17 + (0xfffffffe < uVar25);
        uVar21 = uVar16 + bVar1;
        uVar14 = (local_120[uVar13 + 7] >> uVar14 ^ 0x20000) + (uint)CARRY4(uVar16,(uint)bVar1);
        bVar2 = (byte)uVar22;
        bVar4 = (byte)(uVar22 >> 8);
        bVar5 = (byte)(uVar22 >> 0x10);
        bVar3 = (byte)(uVar22 >> 0x18);
        uVar13 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                                 bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                               bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                             bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1
                                          ) << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                       bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) <<
                         8 | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                              bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                            bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                          bVar3 >> 6 & 1) << 1 | bVar3 >> 7)) + 0x20;
        bVar2 = (byte)uVar11;
        bVar4 = (byte)(uVar24 >> 8);
        bVar5 = (byte)(uVar24 >> 0x10);
        bVar3 = (byte)(uVar24 >> 0x18);
        if (uVar11 != 0) {
          uVar13 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                            bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                          bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                        bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 0x18 |
                           (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                            bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                          bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                        bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                           (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                            bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                          bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                        bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8 |
                           (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                            bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                          bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                        bVar3 >> 6 & 1) << 1 | bVar3 >> 7));
        }
        bVar2 = (byte)uVar12;
        bVar4 = (byte)(uVar12 >> 8);
        bVar5 = (byte)(uVar12 >> 0x10);
        bVar6 = (byte)uVar15;
        bVar7 = (byte)(uVar15 >> 8);
        bVar8 = (byte)(uVar15 >> 0x10);
        bVar3 = (byte)(uVar15 >> 0x18);
        iVar18 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                                 bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                               bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                             bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                         (uint)(byte)((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2) << 5)
                         << 8) + 0x20;
        if (uVar15 != 0) {
          iVar18 = LZCOUNT((uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 |
                                            bVar6 >> 2 & 1) << 1 | bVar6 >> 3 & 1) << 1 |
                                          bVar6 >> 4 & 1) << 1 | bVar6 >> 5 & 1) << 1 |
                                        bVar6 >> 6 & 1) << 1 | bVar6 >> 7) << 0x18 |
                           (uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 |
                                            bVar7 >> 2 & 1) << 1 | bVar7 >> 3 & 1) << 1 |
                                          bVar7 >> 4 & 1) << 1 | bVar7 >> 5 & 1) << 1 |
                                        bVar7 >> 6 & 1) << 1 | bVar7 >> 7) << 0x10 |
                           (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 |
                                            bVar8 >> 2 & 1) << 1 | bVar8 >> 3 & 1) << 1 |
                                          bVar8 >> 4 & 1) << 1 | bVar8 >> 5 & 1) << 1 |
                                        bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 8 |
                           (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                            bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                          bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                        bVar3 >> 6 & 1) << 1 | bVar3 >> 7));
        }
        if (uVar11 == 0 && uVar22 == 0) {
          uVar13 = iVar18 + 0x40;
        }
        uVar11 = uVar14 >> 1;
        local_44 = uVar17 >> 1 | uVar21 * -0x80000000;
        local_40 = (uint)((byte)uVar14 & 1) << 0x1f | uVar21 >> 1;
        local_48 = ((uint)((byte)uVar17 & 1) << 0x1f | uVar25 + 1 >> 1) &
                   ~(uint)(uVar13 == (uVar20 & 0x7f));
      }
      local_3c = uVar11 + uVar23 * 0x10000 + 0x3fff0000;
    }
    ldexp__func_48(in_q0,(i32)&local_38);
    uVar20 = local_30;
    uVar12 = local_38;
    uVar15 = local_34;
    iVar18 = iStack_2c;
    goto switchD_00051f40_caseD_0;
  }
  iVar18 = iVar18 + 0x3fff0000;
switchD_00051f40_caseD_0:
  *(uint *)a = uVar12;
  *(uint *)(a + 4) = uVar15;
  *(uint *)(a + 8) = uVar20;
  *(int *)(a + 0xc) = iVar18;
  return;
}

