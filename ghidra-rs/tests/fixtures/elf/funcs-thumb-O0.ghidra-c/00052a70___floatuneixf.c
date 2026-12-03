
void __floatuneixf(u8 *a,usize bits)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  short sVar9;
  uint *puVar10;
  uint in_r2;
  ushort uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  int *piVar16;
  uint uVar17;
  uint uVar18;
  int iVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  f80 in_q0;
  ulonglong uVar27;
  undefined1 auVar28 [16];
  undefined1 auVar29 [16];
  uint local_120 [6];
  uint local_108;
  undefined4 local_104;
  undefined4 local_100;
  undefined4 local_fc;
  undefined4 local_f8;
  undefined4 local_f4;
  undefined4 local_f0;
  undefined4 local_ec;
  undefined4 local_e8;
  undefined4 local_e4;
  uint local_e0 [6];
  undefined4 local_c8;
  undefined4 local_c4;
  undefined4 local_c0;
  undefined4 local_bc;
  uint local_b8 [6];
  int iStack_a0;
  undefined4 uStack_9c;
  undefined4 local_98;
  undefined4 local_94;
  undefined4 local_90;
  undefined4 local_8c;
  undefined4 local_88;
  undefined4 local_84;
  undefined4 local_80;
  undefined4 local_7c;
  uint local_78 [6];
  int local_60;
  int local_5c;
  undefined4 local_58;
  undefined4 local_54;
  undefined4 local_50;
  undefined4 local_4c;
  uint local_48;
  uint local_44;
  short local_40;
  undefined4 local_38;
  undefined4 local_34;
  undefined2 local_30;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (in_r2 == 0) {
    uVar12 = 1;
  }
  else {
    uVar12 = 1 << (0x20U - LZCOUNT(((in_r2 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar12) {
      uVar12 = 8;
    }
  }
  uVar14 = (in_r2 & 0xffff) >> 3;
  if ((in_r2 & 7) != 0) {
    uVar14 = uVar14 + 1;
  }
  uVar24 = (uVar14 + uVar12) - 1 & -uVar12;
  uVar25 = uVar24 & 0xffff;
  uVar12 = uVar25 >> 2;
                    /* Unresolved local var: usize clrsb@[???]
                       Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  sVar9 = 0;
  uVar14 = 0;
  switch(uVar12) {
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: u32 int@[???] */
    uVar12 = *(uint *)bits;
                    /* Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u6 exp@[???] */
    if (uVar12 != 0) {
      uVar24 = LZCOUNT(uVar12);
                    /* Unresolved local var: u7 shift_amt@[???] */
      uVar14 = uVar12 << (uVar24 & 0x1f) | 0x80000000;
      sVar9 = ((ushort)uVar24 ^ 0x1f) +
              ((ushort)((uVar12 >> 1) >> ((uVar24 | 0x20) ^ 0x3f)) | (ushort)(0 << (uVar24 & 0x1f)))
              + 0x3fff;
    }
  case 0:
    a[0] = 0;
    a[1] = 0;
    a[2] = 0;
    a[3] = 0;
    *(uint *)(a + 4) = uVar14;
    *(short *)(a + 8) = sVar9;
    return;
  case 2:
    local_e0[4] = *(undefined4 *)bits;
    local_e0[5] = *(undefined4 *)(bits + 4);
    auVar28 = VectorCopyLong(*(undefined8 *)bits,4,1);
    auVar29._8_8_ = DAT_00052fb8;
    auVar29._0_8_ = DAT_00052fb0;
    auVar29 = VectorShiftLeft(auVar28,auVar29,8,1);
    uVar27 = auVar29._0_8_ | auVar29._8_8_;
    local_e0[1] = (uint)(uVar27 >> 0x20);
    local_e0[0] = (uint)uVar27;
                    /* Unresolved local var: u80 result@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u7 exp@[???] */
    if (local_e0[0] != 0 || local_e0[1] != 0) {
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_e0[3] = 0;
      local_e0[2] = 0;
      local_e4 = 0;
      local_e8 = 0;
      local_ec = 0;
      local_f0 = 0;
      uVar12 = LZCOUNT(local_e0[0]) + 0x20;
      if (local_e0[1] != 0) {
        uVar12 = LZCOUNT(local_e0[1]);
      }
      uVar25 = uVar12 & 0x1f;
      iVar15 = -(uVar12 >> 3 & 0xc);
      uVar14 = *(uint *)((int)local_120 + iVar15 + 0x40);
      iVar19 = *(int *)((int)local_120 + iVar15 + 0x48);
      uVar24 = *(uint *)((int)local_120 + iVar15 + 0x44);
      *(uint *)a = uVar14 << uVar25;
      *(uint *)(a + 4) = uVar24 << uVar25 | (uVar14 >> 1) >> (uVar25 ^ 0x1f) | 0x80000000;
      *(ushort *)(a + 8) =
           ((ushort)uVar12 ^ 0x3f) +
           ((ushort)(iVar19 << uVar25) | (ushort)((uVar24 >> 1) >> (uVar25 ^ 0x1f))) + 0x3fff;
      return;
    }
    break;
  case 3:
    local_b8[4] = *(uint *)bits;
    local_b8[5] = *(int *)(bits + 4);
    iStack_a0 = *(int *)(bits + 8);
                    /* Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((local_b8[4] != 0 || iStack_a0 != 0) || local_b8[5] != 0) {
      iVar15 = LZCOUNT(local_b8[4]) + 0x20;
      if (local_b8[5] != 0) {
        iVar15 = LZCOUNT(local_b8[5]);
      }
      uVar12 = iVar15 + 0x40;
      if (iStack_a0 != 0) {
        uVar12 = LZCOUNT(iStack_a0) + 0x20;
      }
      if ((uVar12 ^ 0x7f) < 0x40) {
                    /* Unresolved local var: u7 shift_amt@[???] */
        local_b8[1] = local_b8[5];
        local_b8[2] = iStack_a0;
        local_bc = 0;
        local_c0 = 0;
        local_c4 = 0;
        uVar25 = (uVar12 ^ 0x40) & 0x1f;
        local_c8 = 0;
        local_b8[0] = local_b8[4];
        iVar15 = -((uVar12 ^ 0x40) >> 3 & 0xc);
        uVar24 = *(uint *)((int)local_b8 + iVar15 + 4);
        uVar14 = uVar24 << uVar25 | (*(uint *)((int)local_b8 + iVar15) >> 1) >> (uVar25 ^ 0x1f);
        uVar11 = (ushort)(*(int *)((int)local_b8 + iVar15 + 8) << uVar25) |
                 (ushort)((uVar24 >> 1) >> (uVar25 ^ 0x1f));
        uVar25 = *(uint *)((int)local_b8 + iVar15) << uVar25;
      }
      else {
                    /* Unresolved local var: bool exact_tie@[???] */
        uVar18 = uVar12 ^ 0x3f;
        local_8c = 0;
        local_90 = 0;
        local_94 = 0;
        local_98 = 0;
        uStack_9c = 0;
        uVar17 = (uVar18 & 0x7f) >> 5;
        uVar26 = uVar18 & 0x1f;
        uVar20 = uVar26 ^ 0x1f;
        uVar14 = local_b8[uVar17 + 5] >> uVar26 | (local_b8[uVar17 + 6] << 1) << uVar20;
        bVar2 = (byte)local_b8[5];
        bVar3 = (byte)(local_b8[5] >> 8);
        bVar4 = (byte)(local_b8[5] >> 0x10);
        bVar1 = (byte)(local_b8[5] >> 0x18);
        uVar25 = local_b8[uVar17 + 4] >> uVar26 | (local_b8[uVar17 + 5] << 1) << uVar20;
        uVar13 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                                 bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                               bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                             bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1
                                          ) << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                       bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) <<
                         8 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                              bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                            bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                          bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) + 0x20;
        uVar24 = uVar14 + (0xfffffffe < uVar25);
        uVar26 = (local_b8[uVar17 + 6] >> uVar26 | (local_b8[uVar17 + 7] << 1) << uVar20) +
                 (uint)CARRY4(uVar14,(uint)(0xfffffffe < uVar25));
        uVar14 = uVar24 >> 1 | uVar26 * -0x80000000;
        bVar2 = (byte)local_b8[4];
        bVar3 = (byte)(local_b8[4] >> 8);
        bVar4 = (byte)(local_b8[4] >> 0x10);
        bVar1 = (byte)(local_b8[4] >> 0x18);
        if (local_b8[4] != 0) {
          uVar13 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                            bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                          bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                        bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 0x18 |
                           (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                            bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                          bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                        bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                           (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                            bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                          bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                        bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8 |
                           (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                            bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                          bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                        bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
        }
        bVar2 = (byte)iStack_a0;
        bVar3 = (byte)((uint)iStack_a0 >> 8);
        bVar4 = (byte)((uint)iStack_a0 >> 0x10);
        bVar1 = (byte)((uint)iStack_a0 >> 0x18);
        iVar15 = 0x40;
        if (iStack_a0 != 0) {
          iVar15 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                            bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                          bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                        bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 0x18 |
                           (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                            bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                          bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                        bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                           (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                            bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                          bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                        bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8 |
                           (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                            bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                          bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                        bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
        }
        if (local_b8[4] == 0 && local_b8[5] == 0) {
          uVar13 = iVar15 + 0x40;
        }
        uVar25 = ((uint)((byte)uVar24 & 1) << 0x1f | uVar25 + 1 >> 1) &
                 ~(uint)(uVar13 == (uVar18 & 0x7f));
        uVar11 = (ushort)((uVar26 & 0xffff) >> 1);
      }
      sVar9 = (short)(uVar12 ^ 0x7f) + uVar11;
      goto LAB_000531b8;
    }
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u128 int@[???]
                       Unresolved local var: u64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u96 int@[???] */
    local_78[4] = *(uint *)bits;
    local_78[5] = *(int *)(bits + 4);
    local_60 = *(int *)(bits + 8);
                    /* Unresolved local var: u80 result@[???]
                       Unresolved local var: u8 exp@[???] */
    local_5c = *(int *)(bits + 0xc);
    if ((local_78[4] == 0 && local_60 == 0) && (local_78[5] == 0 && local_5c == 0)) {
      a[0] = 0;
      a[1] = 0;
      a[2] = 0;
      a[3] = 0;
      a[4] = 0;
      a[5] = 0;
      a[6] = 0;
      a[7] = 0;
      a[8] = 0;
      a[9] = 0;
      return;
    }
    uVar12 = LZCOUNT(local_60) + 0x20;
    if (local_5c != 0) {
      uVar12 = LZCOUNT(local_5c);
    }
    iVar15 = LZCOUNT(local_78[4]) + 0x20;
    if (local_78[5] != 0) {
      iVar15 = LZCOUNT(local_78[5]);
    }
    if (local_60 == 0 && local_5c == 0) {
      uVar12 = iVar15 + 0x40;
    }
    if ((uVar12 ^ 0x7f) < 0x40) {
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_78[1] = local_78[5];
      local_7c = 0;
      local_80 = 0;
      local_84 = 0;
      local_88 = 0;
      local_78[2] = local_60;
      local_78[0] = local_78[4];
      uVar26 = (uVar12 ^ 0x40) & 0x1f;
      iVar15 = -((uVar12 ^ 0x40) >> 3 & 0xc);
      uVar14 = *(uint *)((int)local_b8 + iVar15 + 0x40);
      uVar24 = *(uint *)((int)local_b8 + iVar15 + 0x44);
      uVar25 = uVar14 << uVar26;
      uVar14 = uVar24 << uVar26 | (uVar14 >> 1) >> (uVar26 ^ 0x1f);
      uVar11 = (ushort)(*(int *)((int)local_b8 + iVar15 + 0x48) << uVar26) |
               (ushort)((uVar24 >> 1) >> (uVar26 ^ 0x1f));
    }
    else {
                    /* Unresolved local var: bool exact_tie@[???] */
      uVar18 = uVar12 ^ 0x3f;
      uVar26 = uVar18 & 0x1f;
      local_4c = 0;
      uVar17 = uVar26 ^ 0x1f;
      local_50 = 0;
      bVar2 = (byte)local_5c;
      bVar3 = (byte)((uint)local_5c >> 8);
      bVar4 = (byte)((uint)local_5c >> 0x10);
      bVar1 = (byte)((uint)local_5c >> 0x18);
      local_54 = 0;
      local_58 = 0;
      iVar15 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1)
                                        << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                     bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                               bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                             bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                           bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                        << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                     bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8
                       | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1
                                          ) << 1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                       bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) +
               0x20;
      uVar24 = (uVar18 & 0x7f) >> 5;
      uVar14 = local_b8[uVar24 + 0x15] >> uVar26 | (local_b8[uVar24 + 0x16] << 1) << uVar17;
      uVar13 = local_b8[uVar24 + 0x14] >> uVar26 | (local_b8[uVar24 + 0x15] << 1) << uVar17;
      uVar25 = uVar14 + (0xfffffffe < uVar13);
      uVar24 = (local_b8[uVar24 + 0x16] >> uVar26 | (local_b8[uVar24 + 0x17] << 1) << uVar17) +
               (uint)CARRY4(uVar14,(uint)(0xfffffffe < uVar13));
      uVar14 = uVar25 >> 1 | uVar24 * -0x80000000;
      bVar3 = (byte)local_78[5];
      bVar4 = (byte)(local_78[5] >> 8);
      bVar5 = (byte)(local_78[5] >> 0x10);
      bVar1 = (byte)(local_78[5] >> 0x18);
      bVar6 = (byte)local_78[4];
      bVar7 = (byte)(local_78[4] >> 8);
      bVar8 = (byte)(local_78[4] >> 0x10);
      bVar2 = (byte)(local_78[4] >> 0x18);
      uVar26 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
                                        << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                     bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                               bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                             bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                           bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1)
                                        << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                     bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8
                       | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1
                                          ) << 1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                       bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) +
               0x20;
      if (local_78[4] != 0) {
        uVar26 = LZCOUNT((uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1
                                          ) << 1 | bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 |
                                       bVar6 >> 5 & 1) << 1 | bVar6 >> 6 & 1) << 1 | bVar6 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 |
                                                 bVar7 >> 2 & 1) << 1 | bVar7 >> 3 & 1) << 1 |
                                               bVar7 >> 4 & 1) << 1 | bVar7 >> 5 & 1) << 1 |
                                             bVar7 >> 6 & 1) << 1 | bVar7 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 | bVar8 >> 2 & 1
                                          ) << 1 | bVar8 >> 3 & 1) << 1 | bVar8 >> 4 & 1) << 1 |
                                       bVar8 >> 5 & 1) << 1 | bVar8 >> 6 & 1) << 1 | bVar8 >> 7) <<
                         8 | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                              bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                            bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                          bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
      }
      bVar2 = (byte)local_60;
      bVar3 = (byte)((uint)local_60 >> 8);
      bVar4 = (byte)((uint)local_60 >> 0x10);
      bVar1 = (byte)((uint)local_60 >> 0x18);
      if (local_60 != 0) {
        iVar15 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                                 bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                               bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                             bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1
                                          ) << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                       bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) <<
                         8 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                              bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                            bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                          bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
      }
      if (local_78[4] == 0 && local_78[5] == 0) {
        uVar26 = iVar15 + 0x40;
      }
      uVar25 = ((uint)((byte)uVar25 & 1) << 0x1f | uVar13 + 1 >> 1) &
               ~(uint)(uVar26 == (uVar18 & 0x7f));
      uVar11 = (ushort)((uVar24 & 0xffff) >> 1);
    }
    sVar9 = (short)(uVar12 ^ 0x7f) + uVar11;
LAB_000531b8:
    *(uint *)a = uVar25;
    *(uint *)(a + 4) = uVar14 | 0x80000000;
    *(short *)(a + 8) = sVar9 + 0x3fff;
    return;
  default:
                    /* Unresolved local var: usize clsb@[???] */
    iVar15 = 0;
    if ((uVar24 & 0xffff) != 0) {
      piVar16 = (int *)(uVar25 + bits);
      iVar15 = 0;
      do {
        uVar12 = uVar12 - 1;
        piVar16 = piVar16 + -1;
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
        iVar15 = LZCOUNT(*piVar16) + iVar15;
        if (*piVar16 != 0) break;
      } while (uVar12 != 0);
    }
    uVar14 = uVar25 * 8 - iVar15;
    uVar12 = 0;
    if (0x41 < uVar14) {
      uVar12 = uVar14 - 0x42;
    }
    uVar14 = uVar12 >> 5;
    if (uVar14 != 0) {
      iVar15 = uVar14 << 2;
      piVar16 = (int *)bits;
      do {
        if (*piVar16 != 0) {
          uVar14 = 1;
          goto LAB_00052e7c;
        }
        iVar15 = iVar15 + -4;
        piVar16 = piVar16 + 1;
      } while (iVar15 != 0);
    }
    uVar14 = (uint)((*(uint *)(bits + uVar14 * 4) & ~(-1 << (uVar12 & 0x1f))) != 0);
LAB_00052e7c:
    if ((uVar24 & 0xffff) == 0) {
      bits = 1;
    }
                    /* Unresolved local var: u66 val@[???]
                       Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???] */
    uVar25 = uVar12 & 7;
                    /* Unresolved local var: u72 little_val@[???] */
    puVar10 = (uint *)(bits + (uVar12 >> 3));
    bVar1 = (byte)puVar10[2];
    uVar26 = puVar10[1] >> uVar25 | ((uint)bVar1 << 1) << (~uVar25 & 0x1f);
    uVar24 = *puVar10 >> uVar25 | (puVar10[1] << 1) << (uVar25 ^ 0x1f);
    if ((~uVar12 & 7) == 0) {
                    /* Unresolved local var: u8 tail_byte@[???]
                       Unresolved local var: u66 tail_truncated@[???]
                       Unresolved local var: u7 tail_bits@[???] */
      uVar12 = ((uint)(bVar1 >> uVar25) | (uint)*(byte *)((int)puVar10 + 9) << 1) & 3;
                    /* Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u8 exp@[???] */
      if (((uVar24 == 0 && uVar14 == 0) && uVar12 == 0) && uVar26 == 0) {
LAB_00052f98:
        local_48 = 0;
        local_40 = 0;
        local_44 = 0;
        goto LAB_000532d0;
      }
    }
    else {
      uVar12 = bVar1 >> uVar25 & 3;
      if (((uVar24 == 0 && uVar14 == 0) && (bVar1 >> uVar25 & 3) == 0) && uVar26 == 0)
      goto LAB_00052f98;
    }
    uVar14 = uVar24 | uVar14;
    iVar15 = LZCOUNT(uVar14) + 0x20;
    if (uVar26 != 0) {
      iVar15 = LZCOUNT(uVar26);
    }
    uVar25 = iVar15 + 0x40;
    if (uVar12 != 0) {
      uVar25 = LZCOUNT(uVar12) + 0x20;
    }
    if ((uVar25 ^ 0x7f) < 0x40) {
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_120[0] = uVar14;
      local_120[2] = uVar12;
      local_120[1] = uVar26;
      local_48 = (uVar25 ^ 0x40) & 0x1f;
      iVar15 = -((uVar25 ^ 0x40) >> 3 & 0xc);
      uVar12 = *(uint *)((int)local_120 + iVar15 + 4);
      local_44 = uVar12 << local_48 | (*(uint *)((int)local_120 + iVar15) >> 1) >> (local_48 ^ 0x1f)
      ;
      uVar11 = (ushort)(*(int *)((int)local_120 + iVar15 + 8) << local_48) |
               (ushort)((uVar12 >> 1) >> (local_48 ^ 0x1f));
      local_48 = *(uint *)((int)local_120 + iVar15) << local_48;
    }
    else {
                    /* Unresolved local var: bool exact_tie@[???] */
      uVar23 = uVar25 ^ 0x3f;
      local_f4 = 0;
      uVar21 = uVar23 & 0x1f;
      local_f8 = 0;
      uVar22 = uVar21 ^ 0x1f;
      local_fc = 0;
      local_100 = 0;
      local_104 = 0;
      local_120[4] = uVar14;
      local_120[5] = uVar26;
      local_108 = uVar12;
      uVar13 = (uVar23 & 0x7f) >> 5;
      uVar17 = local_120[uVar13 + 5] >> uVar21 | (local_120[uVar13 + 6] << 1) << uVar22;
      uVar20 = local_120[uVar13 + 4] >> uVar21 | (local_120[uVar13 + 5] << 1) << uVar22;
      uVar18 = uVar17 + (0xfffffffe < uVar20);
      uVar13 = (local_120[uVar13 + 6] >> uVar21 | (local_120[uVar13 + 7] << 1) << uVar22) +
               (uint)CARRY4(uVar17,(uint)(0xfffffffe < uVar20));
      local_44 = uVar18 >> 1 | uVar13 * -0x80000000;
      bVar3 = (byte)uVar26;
      bVar4 = (byte)(uVar26 >> 8);
      bVar5 = (byte)(uVar26 >> 0x10);
      bVar1 = (byte)(uVar26 >> 0x18);
      bVar6 = (byte)uVar14;
      bVar7 = (byte)(uVar24 >> 8);
      bVar8 = (byte)(uVar24 >> 0x10);
      bVar2 = (byte)(uVar24 >> 0x18);
      uVar24 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
                                        << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                     bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                               bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                             bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                           bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1)
                                        << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                     bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8
                       | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1
                                          ) << 1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                       bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) +
               0x20;
      if (uVar14 != 0) {
        uVar24 = LZCOUNT((uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1
                                          ) << 1 | bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 |
                                       bVar6 >> 5 & 1) << 1 | bVar6 >> 6 & 1) << 1 | bVar6 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 |
                                                 bVar7 >> 2 & 1) << 1 | bVar7 >> 3 & 1) << 1 |
                                               bVar7 >> 4 & 1) << 1 | bVar7 >> 5 & 1) << 1 |
                                             bVar7 >> 6 & 1) << 1 | bVar7 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 | bVar8 >> 2 & 1
                                          ) << 1 | bVar8 >> 3 & 1) << 1 | bVar8 >> 4 & 1) << 1 |
                                       bVar8 >> 5 & 1) << 1 | bVar8 >> 6 & 1) << 1 | bVar8 >> 7) <<
                         8 | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                              bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                            bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                          bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
      }
      iVar15 = 0x40;
      if (uVar12 != 0) {
        iVar15 = LZCOUNT((uint)(byte)((((byte)uVar12 & 1) << 1 | (byte)uVar12 >> 1) << 6) << 0x18);
      }
      if (uVar14 == 0 && uVar26 == 0) {
        uVar24 = iVar15 + 0x40;
      }
      uVar11 = (ushort)((uVar13 & 0xffff) >> 1);
      local_48 = ((uint)((byte)uVar18 & 1) << 0x1f | uVar20 + 1 >> 1) &
                 ~(uint)(uVar24 == (uVar23 & 0x7f));
    }
    local_40 = (short)(uVar25 ^ 0x7f) + uVar11 + 0x3fff;
    local_44 = local_44 | 0x80000000;
LAB_000532d0:
    ldexp__func_51(in_q0,(i32)&local_38);
    *(undefined4 *)a = local_38;
    *(undefined4 *)(a + 4) = local_34;
    *(undefined2 *)(a + 8) = local_30;
    return;
  }
  a[0] = 0;
  a[1] = 0;
  a[2] = 0;
  a[3] = 0;
  a[4] = 0;
  a[5] = 0;
  a[6] = 0;
  a[7] = 0;
  a[8] = 0;
  a[9] = 0;
  return;
}

