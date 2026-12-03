
void __floateixf(u8 *a,usize bits)

{
  byte bVar1;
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
  char cVar13;
  uint *puVar14;
  uint in_r2;
  ushort uVar15;
  uint uVar16;
  uint uVar17;
  int iVar18;
  int *piVar19;
  int iVar20;
  uint uVar21;
  int iVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  int iVar26;
  uint uVar27;
  uint uVar28;
  uint uVar29;
  uint uVar30;
  uint uVar31;
  uint uVar32;
  bool bVar33;
  f80 in_q0;
  uint local_138 [6];
  int local_120;
  int local_11c;
  undefined4 local_118;
  undefined4 local_114;
  undefined4 local_110;
  undefined4 local_10c;
  undefined4 local_108;
  undefined4 local_104;
  undefined4 local_100;
  undefined4 local_fc;
  uint uStack_f8;
  uint local_f4 [21];
  int local_a0;
  int local_9c;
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
  ushort local_40;
  undefined4 local_38;
  undefined4 local_34;
  undefined2 local_30;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (in_r2 == 0) {
    uVar16 = 1;
  }
  else {
    uVar16 = 1 << (0x20U - LZCOUNT(((in_r2 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar16) {
      uVar16 = 8;
    }
  }
  uVar23 = (in_r2 & 0xffff) >> 3;
  if ((in_r2 & 7) != 0) {
    uVar23 = uVar23 + 1;
  }
  uVar29 = (uVar23 + uVar16) - 1 & -uVar16;
  uVar16 = (uVar29 & 0xffff) >> 2;
                    /* Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  uVar15 = 0;
  uVar23 = 0;
  switch(uVar16) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: i32 int@[???] */
    uVar16 = *(uint *)bits;
                    /* Unresolved local var: u80 result@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u6 exp@[???] */
    if (uVar16 != 0) {
      uVar23 = uVar16;
      if ((int)uVar16 < 0) {
        uVar23 = -uVar16;
      }
                    /* Unresolved local var: u7 shift_amt@[???] */
      uVar29 = LZCOUNT(uVar23);
      uVar15 = ((ushort)uVar29 ^ 0x1f) +
               ((ushort)((uVar23 >> 1) >> ((uVar29 | 0x20) ^ 0x3f)) | (ushort)(0 << (uVar29 & 0x1f))
               ) + 0x3fff;
      if ((int)uVar16 < 0) {
        uVar15 = uVar15 | 0x8000;
      }
      uVar23 = uVar23 << (uVar29 & 0x1f) | 0x80000000;
    }
    break;
  case 2:
    uVar16 = *(uint *)(bits + 4);
                    /* Unresolved local var: u80 result@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u7 exp@[???] */
    if (*(uint *)bits == 0 && uVar16 == 0) {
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
    uVar23 = (int)uVar16 >> 0x1f;
    uVar29 = *(uint *)bits ^ uVar23;
                    /* Unresolved local var: u7 shift_amt@[???] */
    local_f4[10] = 0;
    local_f4[7] = uVar29 - uVar23;
    local_f4[9] = 0;
    local_f4[6] = 0;
    local_f4[5] = 0;
    local_f4[4] = 0;
    local_f4[3] = 0;
    local_f4[8] = (uVar16 ^ uVar23) - (uVar23 + (uVar29 < uVar23));
    uVar23 = LZCOUNT(local_f4[7]) + 0x20;
    if (local_f4[8] != 0) {
      uVar23 = LZCOUNT(local_f4[8]);
    }
    iVar20 = -(uVar23 >> 3 & 0xc);
    uVar28 = *(uint *)((int)local_f4 + iVar20 + 0x1c);
    uVar29 = *(uint *)((int)local_f4 + iVar20 + 0x20);
    uVar24 = uVar23 & 0x1f;
    uVar15 = ((ushort)(*(int *)((int)local_f4 + iVar20 + 0x24) << uVar24) |
             (ushort)((uVar29 >> 1) >> (uVar24 ^ 0x1f))) + ((ushort)uVar23 ^ 0x3f) + 0x3fff;
    if ((int)uVar16 < 0) {
      uVar15 = uVar15 | 0x8000;
    }
    *(uint *)a = uVar28 << uVar24;
    *(uint *)(a + 4) = uVar29 << uVar24 | (uVar28 >> 1) >> (uVar24 ^ 0x1f) | 0x80000000;
    *(ushort *)(a + 8) = uVar15;
    return;
  case 3:
    uVar24 = *(uint *)bits;
    uVar29 = *(uint *)(bits + 4);
    uVar16 = *(uint *)(bits + 8);
                    /* Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u80 sign_bit@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((uVar24 != 0 || uVar16 != 0) || uVar29 != 0) {
      uVar23 = (int)uVar16 >> 0x1f;
      uVar28 = uVar24 ^ uVar23;
      uVar21 = uVar29 ^ uVar23;
      local_f4[0x13] = uVar28 - uVar23;
      uVar17 = uVar16 ^ uVar23;
      bVar33 = uVar21 - uVar23 < (uint)(uVar23 <= uVar28);
      local_f4[0x14] = uVar21 - (uVar23 + (uVar23 > uVar28));
      local_a0 = uVar17 - (uVar23 + (uVar23 >= uVar21 && !bVar33));
      iVar18 = LZCOUNT(local_f4[0x13]) + 0x20;
      iVar20 = uVar23 + (uVar17 <= uVar23 && (uint)(uVar23 < uVar21 || bVar33) <= uVar17 - uVar23);
      local_9c = -iVar20;
      uVar17 = LZCOUNT(local_a0) + 0x20;
      if (iVar20 != 0) {
        uVar17 = LZCOUNT(local_9c);
      }
      if (local_f4[0x14] != 0) {
        iVar18 = LZCOUNT(local_f4[0x14]);
      }
      if (local_a0 == 0 && local_9c == 0) {
        uVar17 = iVar18 + 0x40;
      }
      if ((uVar17 ^ 0x7f) < 0x40) {
                    /* Unresolved local var: u7 shift_amt@[???] */
        local_f4[0xe] = 0;
        local_f4[0xd] = 0;
        local_f4[0xc] = 0;
        local_f4[0xb] = 0;
        local_f4[0xf] = local_f4[0x13];
        local_f4[0x10] = local_f4[0x14];
        local_f4[0x11] = local_a0;
        iVar20 = -((uVar17 ^ 0x40) >> 3 & 0xc);
        uVar29 = *(uint *)((int)local_f4 + iVar20 + 0x3c);
        uVar21 = *(uint *)((int)local_f4 + iVar20 + 0x40);
        uVar24 = (uVar17 ^ 0x40) & 0x1f;
        uVar23 = uVar29 << uVar24;
        uVar28 = uVar21 << uVar24 | (uVar29 >> 1) >> (uVar24 ^ 0x1f);
        uVar15 = (ushort)(*(int *)((int)local_f4 + iVar20 + 0x44) << uVar24) |
                 (ushort)((uVar21 >> 1) >> (uVar24 ^ 0x1f));
      }
      else {
                    /* Unresolved local var: bool exact_tie@[???] */
        uVar27 = uVar17 ^ 0x3f;
        local_8c = 0;
        local_90 = 0;
        local_94 = 0;
        local_98 = 0;
        uVar23 = (uVar27 & 0x7f) >> 5;
        uVar28 = uVar27 & 0x1f;
        uVar31 = uVar28 ^ 0x1f;
        uVar25 = local_f4[uVar23 + 0x14] >> uVar28 | (local_f4[uVar23 + 0x15] << 1) << uVar31;
        bVar4 = (byte)uVar24;
        bVar5 = (byte)(uVar24 >> 8);
        bVar6 = (byte)(uVar24 >> 0x10);
        bVar2 = (byte)(uVar24 >> 0x18);
        uVar21 = local_f4[uVar23 + 0x13] >> uVar28 | (local_f4[uVar23 + 0x14] << 1) << uVar31;
        bVar7 = (byte)uVar16;
        bVar8 = (byte)(uVar16 >> 8);
        bVar9 = (byte)(uVar16 >> 0x10);
        bVar3 = (byte)(uVar16 >> 0x18);
        uVar30 = uVar25 + (0xfffffffe < uVar21);
        uVar25 = (local_f4[uVar23 + 0x15] >> uVar28 | (local_f4[uVar23 + 0x16] << 1) << uVar31) +
                 (uint)CARRY4(uVar25,(uint)(0xfffffffe < uVar21));
        uVar28 = uVar30 >> 1 | uVar25 * -0x80000000;
        bVar10 = (byte)uVar29;
        bVar11 = (byte)(uVar29 >> 8);
        bVar12 = (byte)(uVar29 >> 0x10);
        bVar1 = (byte)(uVar29 >> 0x18);
        uVar23 = LZCOUNT((uint)(byte)((((((((bVar10 & 1) << 1 | bVar10 >> 1 & 1) << 1 |
                                          bVar10 >> 2 & 1) << 1 | bVar10 >> 3 & 1) << 1 |
                                        bVar10 >> 4 & 1) << 1 | bVar10 >> 5 & 1) << 1 |
                                      bVar10 >> 6 & 1) << 1 | bVar10 >> 7) << 0x18 |
                         (uint)(byte)((((((((bVar11 & 1) << 1 | bVar11 >> 1 & 1) << 1 |
                                          bVar11 >> 2 & 1) << 1 | bVar11 >> 3 & 1) << 1 |
                                        bVar11 >> 4 & 1) << 1 | bVar11 >> 5 & 1) << 1 |
                                      bVar11 >> 6 & 1) << 1 | bVar11 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar12 & 1) << 1 | bVar12 >> 1 & 1) << 1 |
                                          bVar12 >> 2 & 1) << 1 | bVar12 >> 3 & 1) << 1 |
                                        bVar12 >> 4 & 1) << 1 | bVar12 >> 5 & 1) << 1 |
                                      bVar12 >> 6 & 1) << 1 | bVar12 >> 7) << 8 |
                         (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1
                                          ) << 1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                       bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) +
                 0x20;
        if (uVar24 != 0) {
          uVar23 = LZCOUNT((uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                            bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                          bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                        bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x18 |
                           (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                            bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                          bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                        bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 0x10 |
                           (uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 |
                                            bVar6 >> 2 & 1) << 1 | bVar6 >> 3 & 1) << 1 |
                                          bVar6 >> 4 & 1) << 1 | bVar6 >> 5 & 1) << 1 |
                                        bVar6 >> 6 & 1) << 1 | bVar6 >> 7) << 8 |
                           (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                            bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                          bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                        bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
        }
        bVar2 = (char)bVar3 >> 7;
        iVar20 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                                 bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                               bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                             bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                         8 | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                              bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                            bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                          bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) + 0x20;
        if (uVar16 != 0) {
          iVar20 = LZCOUNT((uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 |
                                            bVar7 >> 2 & 1) << 1 | bVar7 >> 3 & 1) << 1 |
                                          bVar7 >> 4 & 1) << 1 | bVar7 >> 5 & 1) << 1 |
                                        bVar7 >> 6 & 1) << 1 | bVar7 >> 7) << 0x18 |
                           (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 |
                                            bVar8 >> 2 & 1) << 1 | bVar8 >> 3 & 1) << 1 |
                                          bVar8 >> 4 & 1) << 1 | bVar8 >> 5 & 1) << 1 |
                                        bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 0x10 |
                           (uint)(byte)((((((((bVar9 & 1) << 1 | bVar9 >> 1 & 1) << 1 |
                                            bVar9 >> 2 & 1) << 1 | bVar9 >> 3 & 1) << 1 |
                                          bVar9 >> 4 & 1) << 1 | bVar9 >> 5 & 1) << 1 |
                                        bVar9 >> 6 & 1) << 1 | bVar9 >> 7) << 8 |
                           (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                            bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                          bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                        bVar3 >> 6 & 1) << 1 | bVar3 >> 7));
        }
        if (uVar24 == 0 && uVar29 == 0) {
          uVar23 = iVar20 + 0x40;
        }
        uVar23 = ((uint)((byte)uVar30 & 1) << 0x1f | uVar21 + 1 >> 1) &
                 ~(uint)(uVar23 == (uVar27 & 0x7f));
        uVar15 = (ushort)((uVar25 & 0xffff) >> 1);
      }
      uVar15 = (short)(uVar17 ^ 0x7f) + uVar15 + 0x3fff | (ushort)(uVar16 >> 0x10) & 0x8000;
      goto LAB_000559a4;
    }
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: i64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
    uVar24 = *(uint *)bits;
    uVar23 = *(uint *)(bits + 4);
    uVar29 = *(uint *)(bits + 8);
                    /* Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u80 sign_bit@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u8 exp@[???] */
    uVar16 = *(uint *)(bits + 0xc);
    if ((uVar24 == 0 && uVar29 == 0) && (uVar23 == 0 && uVar16 == 0)) {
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
    uVar28 = (int)uVar16 >> 0x1f;
    uVar17 = uVar24 ^ uVar28;
    uVar25 = uVar23 ^ uVar28;
    local_78[4] = uVar17 - uVar28;
    uVar21 = uVar29 ^ uVar28;
    bVar33 = uVar25 - uVar28 < (uint)(uVar28 <= uVar17);
    local_78[5] = uVar25 - (uVar28 + (uVar28 > uVar17));
    local_60 = uVar21 - (uVar28 + (uVar28 >= uVar25 && !bVar33));
    iVar20 = LZCOUNT(local_78[4]) + 0x20;
    uVar17 = LZCOUNT(local_60) + 0x20;
    local_5c = (uVar16 ^ uVar28) -
               (uVar28 + (uVar21 <= uVar28 && (uint)(uVar28 < uVar25 || bVar33) <= uVar21 - uVar28))
    ;
    if (local_5c != 0) {
      uVar17 = LZCOUNT(local_5c);
    }
    if (local_78[5] != 0) {
      iVar20 = LZCOUNT(local_78[5]);
    }
    if (local_60 == 0 && local_5c == 0) {
      uVar17 = iVar20 + 0x40;
    }
    if ((uVar17 ^ 0x7f) < 0x40) {
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_78[0] = local_78[4];
      local_7c = 0;
      local_80 = 0;
      local_84 = 0;
      local_88 = 0;
      local_78[1] = local_78[5];
      local_78[2] = local_60;
      iVar20 = -((uVar17 ^ 0x40) >> 3 & 0xc);
      uVar29 = *(uint *)((int)local_f4 + iVar20 + 0x7c);
      uVar21 = *(uint *)((int)local_f4 + iVar20 + 0x80);
      uVar24 = (uVar17 ^ 0x40) & 0x1f;
      uVar23 = uVar29 << uVar24;
      uVar28 = uVar21 << uVar24 | (uVar29 >> 1) >> (uVar24 ^ 0x1f);
      uVar15 = (ushort)(*(int *)((int)local_f4 + iVar20 + 0x84) << uVar24) |
               (ushort)((uVar21 >> 1) >> (uVar24 ^ 0x1f));
    }
    else {
                    /* Unresolved local var: bool exact_tie@[???] */
      uVar31 = uVar17 ^ 0x3f;
      local_4c = 0;
      local_50 = 0;
      bVar3 = (byte)uVar16;
      bVar1 = (byte)(uVar16 >> 8);
      bVar4 = (byte)(uVar16 >> 0x10);
      bVar2 = (byte)(uVar16 >> 0x18);
      local_54 = 0;
      local_58 = 0;
      iVar20 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
                                        << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                     bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                               bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                             bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                           bVar1 >> 6 & 1) << 1 | bVar1 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                        << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                     bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8
                       | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) +
               0x20;
      uVar28 = (uVar31 & 0x7f) >> 5;
      uVar25 = uVar31 & 0x1f;
      uVar32 = uVar25 ^ 0x1f;
      uVar27 = local_f4[uVar28 + 0x24] >> uVar25 | (local_f4[uVar28 + 0x25] << 1) << uVar32;
      uVar21 = local_f4[uVar28 + 0x23] >> uVar25 | (local_f4[uVar28 + 0x24] << 1) << uVar32;
      bVar1 = (byte)uVar24;
      bVar4 = (byte)(uVar24 >> 8);
      bVar5 = (byte)(uVar24 >> 0x10);
      bVar2 = (byte)(uVar24 >> 0x18);
      uVar30 = uVar27 + (0xfffffffe < uVar21);
      uVar27 = (local_f4[uVar28 + 0x25] >> uVar25 | (local_f4[uVar28 + 0x26] << 1) << uVar32) +
               (uint)CARRY4(uVar27,(uint)(0xfffffffe < uVar21));
      uVar28 = uVar30 >> 1 | uVar27 * -0x80000000;
      bVar6 = (byte)uVar23;
      bVar7 = (byte)(uVar23 >> 8);
      bVar8 = (byte)(uVar23 >> 0x10);
      bVar3 = (byte)(uVar23 >> 0x18);
      uVar25 = LZCOUNT((uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1)
                                        << 1 | bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 |
                                     bVar6 >> 5 & 1) << 1 | bVar6 >> 6 & 1) << 1 | bVar6 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 |
                                               bVar7 >> 2 & 1) << 1 | bVar7 >> 3 & 1) << 1 |
                                             bVar7 >> 4 & 1) << 1 | bVar7 >> 5 & 1) << 1 |
                                           bVar7 >> 6 & 1) << 1 | bVar7 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 | bVar8 >> 2 & 1)
                                        << 1 | bVar8 >> 3 & 1) << 1 | bVar8 >> 4 & 1) << 1 |
                                     bVar8 >> 5 & 1) << 1 | bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 8
                       | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
                                          ) << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7)) +
               0x20;
      if (uVar24 != 0) {
        uVar25 = LZCOUNT((uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1
                                          ) << 1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                       bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7) <<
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
      bVar3 = (byte)uVar29;
      bVar1 = (byte)(uVar29 >> 8);
      bVar4 = (byte)(uVar29 >> 0x10);
      bVar2 = (byte)(uVar29 >> 0x18);
      if (uVar29 != 0) {
        iVar20 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
                                          ) << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                                 bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                               bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                             bVar1 >> 6 & 1) << 1 | bVar1 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1
                                          ) << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                       bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) <<
                         8 | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                              bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                            bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                          bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
      }
      if (uVar24 == 0 && uVar23 == 0) {
        uVar25 = iVar20 + 0x40;
      }
      uVar23 = ((uint)((byte)uVar30 & 1) << 0x1f | uVar21 + 1 >> 1) &
               ~(uint)(uVar25 == (uVar31 & 0x7f));
      uVar15 = (ushort)((uVar27 & 0xffff) >> 1);
    }
    uVar15 = (short)(uVar17 ^ 0x7f) + uVar15 + 0x3fff | (ushort)(uVar16 >> 0x10) & 0x8000;
LAB_000559a4:
    *(uint *)a = uVar23;
    *(uint *)(a + 4) = uVar28 | 0x80000000;
    *(ushort *)(a + 8) = uVar15;
    return;
  default:
                    /* Unresolved local var: u32 sign_bits@[???]
                       Unresolved local var: usize clsb@[???] */
    iVar20 = 0;
    if ((uVar29 & 0xffff) != 0) {
      iVar18 = uVar16 - 1;
      uVar16 = *(int *)(bits + iVar18 * 4) >> 0x1f;
      iVar20 = 0;
      do {
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
        uVar23 = *(uint *)(bits + iVar18 * 4);
        iVar20 = LZCOUNT(uVar23 ^ uVar16) + iVar20;
        if (uVar23 != uVar16) break;
        bVar33 = iVar18 != 0;
        iVar18 = iVar18 + -1;
      } while (bVar33);
    }
    uVar23 = ((uVar29 & 0xffff) << 3 | 1) - iVar20;
    uVar16 = 0;
    if (0x42 < uVar23) {
      uVar16 = uVar23 - 0x43;
    }
    uVar23 = uVar16 >> 5;
    if (uVar23 != 0) {
      iVar20 = uVar23 << 2;
      piVar19 = (int *)bits;
      do {
        if (*piVar19 != 0) {
          uVar23 = 1;
          goto LAB_000555cc;
        }
        iVar20 = iVar20 + -4;
        piVar19 = piVar19 + 1;
      } while (iVar20 != 0);
    }
    uVar23 = (uint)((*(uint *)(bits + uVar23 * 4) & ~(-1 << (uVar16 & 0x1f))) != 0);
LAB_000555cc:
    if ((uVar29 & 0xffff) == 0) {
      bits = 1;
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u67 val@[???] */
    uVar24 = uVar16 & 7;
                    /* Unresolved local var: u72 little_val@[???] */
    puVar14 = (uint *)(bits + (uVar16 >> 3));
    bVar2 = (byte)puVar14[2];
    uVar28 = puVar14[1] >> uVar24 | ((uint)bVar2 << 1) << (~uVar24 & 0x1f);
    uVar29 = *puVar14 >> uVar24 | (puVar14[1] << 1) << (uVar24 ^ 0x1f);
    if (uVar24 < 6) {
      uVar16 = bVar2 >> uVar24 & 7;
      if (((uVar29 == 0 && uVar23 == 0) && (bVar2 >> uVar24 & 7) == 0) && uVar28 == 0)
      goto LAB_00055774;
    }
    else {
                    /* Unresolved local var: u7 tail_bits@[???]
                       Unresolved local var: u67 tail_truncated@[???] */
      uVar16 = 0x43 - (uVar16 + 3 & 7);
      local_f4[2] = 0;
      local_f4[1] = 0;
      local_f4[0] = 0;
      local_fc = 0;
      local_100 = 0;
      local_104 = 0;
      local_108 = 0;
      iVar20 = -(uVar16 >> 3 & 0xc);
      uStack_f8 = (uint)*(byte *)((int)puVar14 + 9);
      uVar16 = uVar16 & 0x1f;
      uVar16 = (*(int *)((int)local_f4 + iVar20 + 4) << uVar16 |
                (*(uint *)((int)local_f4 + iVar20) >> 1) >> (uVar16 ^ 0x1f) |
               (uint)(bVar2 >> uVar24)) & 7;
                    /* Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u8 exp@[???] */
      if (((uVar29 == 0 && uVar23 == 0) && uVar16 == 0) && uVar28 == 0) {
LAB_00055774:
        local_48 = 0;
        local_40 = 0;
        local_44 = 0;
        goto LAB_00055ad8;
      }
    }
    uVar23 = uVar29 | uVar23;
    uVar24 = (int)(uVar16 << 0x1d) >> 0x1f;
    uVar21 = uVar23 ^ uVar24;
    uVar25 = uVar28 ^ uVar24;
    uVar30 = uVar21 - uVar24;
    uVar17 = (int)(uVar16 << 0x1d) >> 0x1d ^ uVar24;
    bVar33 = uVar25 - uVar24 < (uint)(uVar24 <= uVar21);
    iVar26 = uVar25 - (uVar24 + (uVar24 > uVar21));
    iVar22 = uVar17 - (uVar24 + (uVar24 >= uVar25 && !bVar33));
    iVar20 = uVar24 + (uVar17 <= uVar24 && (uint)(uVar24 < uVar25 || bVar33) <= uVar17 - uVar24);
    iVar18 = -iVar20;
    uVar24 = LZCOUNT(iVar22) + 0x20;
    if (iVar20 != 0) {
      uVar24 = LZCOUNT(iVar18);
    }
    iVar20 = LZCOUNT(uVar30) + 0x20;
    if (iVar26 != 0) {
      iVar20 = LZCOUNT(iVar26);
    }
    if (iVar22 == 0 && iVar18 == 0) {
      uVar24 = iVar20 + 0x40;
    }
    if ((uVar24 ^ 0x7f) < 0x40) {
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_138[1] = iVar26;
      local_138[0] = uVar30;
      local_138[2] = iVar22;
      local_48 = (uVar24 ^ 0x40) & 0x1f;
      iVar20 = -((uVar24 ^ 0x40) >> 3 & 0xc);
      uVar23 = *(uint *)((int)local_138 + iVar20 + 4);
      local_44 = uVar23 << local_48 | (*(uint *)((int)local_138 + iVar20) >> 1) >> (local_48 ^ 0x1f)
      ;
      uVar15 = (ushort)(*(int *)((int)local_138 + iVar20 + 8) << local_48) |
               (ushort)((uVar23 >> 1) >> (local_48 ^ 0x1f));
      local_48 = *(uint *)((int)local_138 + iVar20) << local_48;
    }
    else {
                    /* Unresolved local var: bool exact_tie@[???] */
      local_138[5] = iVar26;
      uVar27 = uVar24 ^ 0x3f;
      local_138[4] = uVar30;
      local_10c = 0;
      local_110 = 0;
      uVar31 = uVar27 & 0x1f;
      local_114 = 0;
      local_118 = 0;
      local_120 = iVar22;
      local_11c = iVar18;
      uVar17 = (uVar27 & 0x7f) >> 5;
      uVar32 = uVar31 ^ 0x1f;
      uVar25 = local_138[uVar17 + 5] >> uVar31 | (local_138[uVar17 + 6] << 1) << uVar32;
      uVar21 = local_138[uVar17 + 4] >> uVar31 | (local_138[uVar17 + 5] << 1) << uVar32;
      uVar30 = uVar25 + (0xfffffffe < uVar21);
      uVar17 = (local_138[uVar17 + 6] >> uVar31 | (local_138[uVar17 + 7] << 1) << uVar32) +
               (uint)CARRY4(uVar25,(uint)(0xfffffffe < uVar21));
      bVar1 = (byte)uVar23;
      bVar4 = (byte)(uVar29 >> 8);
      bVar5 = (byte)(uVar29 >> 0x10);
      bVar2 = (byte)(uVar29 >> 0x18);
      local_44 = uVar30 >> 1 | uVar17 * -0x80000000;
      bVar6 = (byte)uVar28;
      bVar7 = (byte)(uVar28 >> 8);
      bVar8 = (byte)(uVar28 >> 0x10);
      bVar3 = (byte)(uVar28 >> 0x18);
      uVar29 = LZCOUNT((uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1)
                                        << 1 | bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 |
                                     bVar6 >> 5 & 1) << 1 | bVar6 >> 6 & 1) << 1 | bVar6 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 |
                                               bVar7 >> 2 & 1) << 1 | bVar7 >> 3 & 1) << 1 |
                                             bVar7 >> 4 & 1) << 1 | bVar7 >> 5 & 1) << 1 |
                                           bVar7 >> 6 & 1) << 1 | bVar7 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 | bVar8 >> 2 & 1)
                                        << 1 | bVar8 >> 3 & 1) << 1 | bVar8 >> 4 & 1) << 1 |
                                     bVar8 >> 5 & 1) << 1 | bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 8
                       | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
                                          ) << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7)) +
               0x20;
      if (uVar23 != 0) {
        uVar29 = LZCOUNT((uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1
                                          ) << 1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                       bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7) <<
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
      bVar2 = (byte)((int)(uVar16 << 0x1d) >> 0x1f);
      cVar13 = (char)((uVar16 << 0x1d) >> 0x18);
      bVar3 = cVar13 >> 5;
      bVar1 = cVar13 >> 7;
      iVar20 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1)
                                        << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                     bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                               bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                             bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                           bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1)
                                        << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                     bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 8
                       | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) +
               0x20;
      if (uVar16 != 0) {
        iVar20 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
                                          ) << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                                 bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                               bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                             bVar1 >> 6 & 1) << 1 | bVar1 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1
                                          ) << 1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                       bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7) <<
                         8 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                              bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                            bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                          bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
      }
      if (uVar23 == 0 && uVar28 == 0) {
        uVar29 = iVar20 + 0x40;
      }
      local_48 = ((uint)((byte)uVar30 & 1) << 0x1f | uVar21 + 1 >> 1) &
                 ~(uint)(uVar29 == (uVar27 & 0x7f));
      uVar15 = (ushort)((uVar17 & 0xffff) >> 1);
    }
    local_44 = local_44 | 0x80000000;
    local_40 = (short)(uVar24 ^ 0x7f) + uVar15 + 0x3fff | (ushort)((uVar16 & 4) << 0xd);
LAB_00055ad8:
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
  *(uint *)(a + 4) = uVar23;
  *(ushort *)(a + 8) = uVar15;
  return;
}

