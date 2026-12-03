
void __floateitf(u8 *a,usize bits)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  char cVar9;
  ushort *puVar10;
  uint in_r2;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  int iVar15;
  uint uVar16;
  int *piVar17;
  int iVar18;
  uint uVar19;
  uint uVar20;
  int iVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  uint uVar27;
  bool bVar28;
  f128 in_q0;
  uint local_118 [7];
  int iStack_fc;
  undefined4 uStack_f8;
  undefined4 local_f4;
  undefined4 local_f0;
  undefined4 local_ec;
  undefined4 local_e8;
  undefined4 local_e4;
  undefined4 local_e0;
  undefined4 local_dc;
  int iStack_d8;
  uint local_d4 [30];
  int local_5c;
  undefined4 local_58;
  undefined4 local_54;
  undefined4 local_50;
  undefined4 local_4c;
  uint local_48;
  uint local_44;
  uint local_40;
  uint local_3c;
  uint local_38;
  uint local_34;
  uint local_30;
  uint uStack_2c;
  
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
  uVar19 = (in_r2 & 0xffff) >> 3;
  if ((in_r2 & 7) != 0) {
    uVar19 = uVar19 + 1;
  }
  uVar26 = (uVar19 + uVar11) - 1 & -uVar11;
  uVar19 = 0;
  uVar11 = (uVar26 & 0xffff) >> 2;
                    /* Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  uVar12 = 0;
  uVar13 = 0;
  uVar16 = 0;
  switch(uVar11) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: i32 int@[???] */
    iStack_d8 = *(int *)bits;
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u6 exp@[???] */
    if (iStack_d8 != 0) {
      bVar28 = iStack_d8 < 0;
      if (bVar28) {
        iStack_d8 = -iStack_d8;
      }
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_d4[2] = 0;
      uVar11 = 0x70 - (LZCOUNT(iStack_d8) ^ 0x1fU);
      local_d4[1] = 0;
      local_d4[0] = 0;
      local_dc = 0;
      local_e0 = 0;
      uVar19 = uVar11 & 0x1f;
      iVar18 = -(uVar11 >> 3 & 0xc);
      local_e4 = 0;
      local_e8 = 0;
      uVar11 = *(uint *)((int)local_d4 + iVar18 + 4);
      uVar13 = 0;
      uVar16 = ((*(int *)((int)local_d4 + iVar18 + 8) << uVar19 | (uVar11 >> 1) >> (uVar19 ^ 0x1f))
               ^ 0x10000) + (LZCOUNT(iStack_d8) ^ 0x1fU) * 0x10000 + 0x3fff0000;
      if (bVar28) {
        uVar16 = uVar16 | 0x80000000;
      }
      uVar19 = uVar11 << uVar19 | (*(uint *)((int)local_d4 + iVar18) >> 1) >> (uVar19 ^ 0x1f);
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: i64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: i96 int@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u7 exp@[???] */
    }
    break;
  case 2:
    uVar11 = *(uint *)(bits + 4);
    uVar19 = 0;
    if (*(uint *)bits == 0 && uVar11 == 0) {
      uVar13 = 0;
    }
    else {
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_d4[10] = 0;
      uVar19 = (int)uVar11 >> 0x1f;
      local_d4[9] = 0;
      local_d4[6] = 0;
      local_d4[5] = 0;
      local_d4[4] = 0;
      local_d4[3] = 0;
      uVar12 = *(uint *)bits ^ uVar19;
      local_d4[7] = uVar12 - uVar19;
      local_d4[8] = (uVar11 ^ uVar19) - (uVar19 + (uVar12 < uVar19));
      uVar19 = LZCOUNT(local_d4[7]) + 0x20;
      if (local_d4[8] != 0) {
        uVar19 = LZCOUNT(local_d4[8]);
      }
      uVar12 = 0x70 - (uVar19 ^ 0x3f);
      uVar26 = uVar12 & 0x1f;
      iVar18 = -(uVar12 >> 3 & 0xc);
      uVar12 = *(uint *)((int)local_d4 + iVar18 + 0x1c);
      uVar20 = *(uint *)((int)local_d4 + iVar18 + 0x20);
      uVar24 = *(uint *)((int)local_d4 + iVar18 + 0x24);
      uVar22 = uVar26 ^ 0x1f;
      uVar16 = ((*(int *)((int)local_d4 + iVar18 + 0x28) << uVar26 | (uVar24 >> 1) >> uVar22) ^
               0x10000) + (uVar19 ^ 0x3f) * 0x10000 + 0x3fff0000;
      uVar13 = uVar20 << uVar26 | (uVar12 >> 1) >> uVar22;
      if ((int)uVar11 < 0) {
        uVar16 = uVar16 | 0x80000000;
      }
      uVar19 = uVar24 << uVar26 | (uVar20 >> 1) >> uVar22;
      uVar12 = uVar12 << uVar26;
    }
    break;
  case 3:
    uVar11 = *(uint *)(bits + 8);
                    /* Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u8 exp@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???] */
    if ((*(uint *)bits == 0 && uVar11 == 0) && *(uint *)(bits + 4) == 0) {
      uVar19 = 0;
      uVar12 = 0;
    }
    else {
      uVar16 = (int)uVar11 >> 0x1f;
      uVar12 = *(uint *)bits ^ uVar16;
      uVar19 = *(uint *)(bits + 4) ^ uVar16;
      uVar11 = uVar11 ^ uVar16;
      bVar28 = uVar19 - uVar16 < (uint)(uVar16 <= uVar12);
      local_d4[0x10] = uVar19 - (uVar16 + (uVar16 > uVar12));
      local_d4[0x11] = uVar11 - (uVar16 + (uVar16 >= uVar19 && !bVar28));
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_d4[0xe] = 0;
      local_d4[0xd] = 0;
      local_d4[0xc] = 0;
      uVar26 = LZCOUNT(local_d4[0x11]) + 0x20;
      local_d4[0xb] = 0;
      iVar18 = uVar16 + (uVar11 <= uVar16 && (uint)(uVar16 < uVar19 || bVar28) <= uVar11 - uVar16);
      local_d4[0x12] = -iVar18;
      local_d4[0xf] = uVar12 - uVar16;
      iVar14 = LZCOUNT(uVar12 - uVar16) + 0x20;
      if (iVar18 != 0) {
        uVar26 = LZCOUNT(local_d4[0x12]);
      }
      if (local_d4[0x10] != 0) {
        iVar14 = LZCOUNT(local_d4[0x10]);
      }
      if (local_d4[0x11] == 0 && local_d4[0x12] == 0) {
        uVar26 = iVar14 + 0x40;
      }
      uVar11 = 0x70 - (uVar26 ^ 0x7f);
      iVar18 = -(uVar11 >> 3 & 0xc);
      uVar19 = *(uint *)((int)local_d4 + iVar18 + 0x3c);
      uVar22 = *(uint *)((int)local_d4 + iVar18 + 0x40);
      uVar20 = *(uint *)((int)local_d4 + iVar18 + 0x44);
      uVar11 = uVar11 & 0x1f;
      uVar24 = uVar11 ^ 0x1f;
      uVar12 = uVar19 << uVar11;
      uVar13 = uVar22 << uVar11 | (uVar19 >> 1) >> uVar24;
      uVar19 = uVar20 << uVar11 | (uVar22 >> 1) >> uVar24;
      uVar16 = ((*(int *)((int)local_d4 + iVar18 + 0x48) << uVar11 | (uVar20 >> 1) >> uVar24) ^
               0x10000) + (uVar26 ^ 0x7f) * 0x10000 + 0x3fff0000 | uVar16 & 0x80000000;
    }
    break;
  case 4:
    uVar22 = *(uint *)bits;
    uVar12 = *(uint *)(bits + 4);
    uVar26 = *(uint *)(bits + 8);
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u8 exp@[???] */
    uVar11 = *(uint *)(bits + 0xc);
    if ((uVar22 == 0 && uVar26 == 0) && (uVar12 == 0 && uVar11 == 0)) {
      uVar12 = 0;
    }
    else {
      uVar19 = (int)uVar11 >> 0x1f;
      uVar16 = uVar22 ^ uVar19;
      uVar24 = uVar12 ^ uVar19;
      local_d4[0x1b] = uVar16 - uVar19;
      uVar13 = uVar26 ^ uVar19;
      bVar28 = uVar24 - uVar19 < (uint)(uVar19 <= uVar16);
      local_d4[0x1c] = uVar24 - (uVar19 + (uVar19 > uVar16));
      local_d4[0x1d] = uVar13 - (uVar19 + (uVar19 >= uVar24 && !bVar28));
      local_5c = (uVar11 ^ uVar19) -
                 (uVar19 + (uVar13 <= uVar19 && (uint)(uVar19 < uVar24 || bVar28) <= uVar13 - uVar19
                           ));
      uVar19 = LZCOUNT(local_d4[0x1d]) + 0x20;
      if (local_5c != 0) {
        uVar19 = LZCOUNT(local_5c);
      }
      iVar18 = LZCOUNT(local_d4[0x1b]) + 0x20;
      if (local_d4[0x1c] != 0) {
        iVar18 = LZCOUNT(local_d4[0x1c]);
      }
      if (local_d4[0x1d] == 0 && local_5c == 0) {
        uVar19 = iVar18 + 0x40;
      }
      uVar16 = uVar19 ^ 0x7f;
      if (uVar16 < 0x71) {
                    /* Unresolved local var: u7 shift_amt@[???] */
        local_d4[0x19] = local_d4[0x1d];
        local_d4[0x16] = 0;
        local_d4[0x15] = 0;
        local_d4[0x14] = 0;
        local_d4[0x13] = 0;
        local_d4[0x1a] = local_5c;
        local_d4[0x17] = local_d4[0x1b];
        uVar22 = 0x70 - uVar16 & 0x1f;
        local_d4[0x18] = local_d4[0x1c];
        iVar18 = -(0x70 - uVar16 >> 3 & 0xc);
        uVar12 = *(uint *)((int)local_d4 + iVar18 + 0x5c);
        uVar19 = *(uint *)((int)local_d4 + iVar18 + 0x60);
        uVar24 = *(uint *)((int)local_d4 + iVar18 + 100);
        uVar26 = uVar22 ^ 0x1f;
        uVar13 = uVar19 << uVar22 | (uVar12 >> 1) >> uVar26;
        uVar19 = uVar24 << uVar22 | (uVar19 >> 1) >> uVar26;
        uVar12 = uVar12 << uVar22;
        uVar26 = (*(int *)((int)local_d4 + iVar18 + 0x68) << uVar22 | (uVar24 >> 1) >> uVar26) ^
                 0x10000;
      }
      else {
                    /* Unresolved local var: bool exact_tie@[???] */
        uVar19 = 0xe - uVar19;
        local_4c = 0;
        local_50 = 0;
        local_54 = 0;
        local_58 = 0;
        uVar13 = (uVar19 & 0x7f) >> 5;
        uVar27 = uVar19 & 0x1f;
        uVar20 = uVar27 ^ 0x1f;
        uVar23 = local_d4[uVar13 + 0x1d] >> uVar27 | (local_d4[uVar13 + 0x1e] << 1) << uVar20;
        uVar24 = local_d4[uVar13 + 0x1c] >> uVar27 | (local_d4[uVar13 + 0x1d] << 1) << uVar20;
        uVar20 = local_d4[uVar13 + 0x1b] >> uVar27 | (local_d4[uVar13 + 0x1c] << 1) << uVar20;
        bVar28 = CARRY4(uVar24,(uint)(0xfffffffe < uVar20));
        uVar24 = uVar24 + (0xfffffffe < uVar20);
        uVar25 = uVar23 + bVar28;
        uVar23 = (local_d4[uVar13 + 0x1e] >> uVar27 ^ 0x20000) + (uint)CARRY4(uVar23,(uint)bVar28);
        uVar13 = uVar24 >> 1 | uVar25 * -0x80000000;
        bVar3 = (byte)uVar12;
        bVar4 = (byte)(uVar12 >> 8);
        bVar5 = (byte)(uVar12 >> 0x10);
        bVar1 = (byte)(uVar12 >> 0x18);
        bVar6 = (byte)uVar22;
        bVar7 = (byte)(uVar22 >> 8);
        bVar8 = (byte)(uVar22 >> 0x10);
        bVar2 = (byte)(uVar22 >> 0x18);
        uVar27 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
                                          ) << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                                 bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                               bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                             bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1
                                          ) << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                       bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) <<
                         8 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                              bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                            bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                          bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) + 0x20;
        if (uVar22 != 0) {
          uVar27 = LZCOUNT((uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 |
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
                           (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                            bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                          bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                        bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
        }
        bVar3 = (byte)uVar11;
        bVar4 = (byte)(uVar11 >> 8);
        bVar5 = (byte)(uVar11 >> 0x10);
        bVar1 = (byte)(uVar11 >> 0x18);
        bVar6 = (byte)uVar26;
        bVar7 = (byte)(uVar26 >> 8);
        bVar8 = (byte)(uVar26 >> 0x10);
        bVar2 = (byte)(uVar26 >> 0x18);
        iVar18 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
                                          ) << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                                 bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                               bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                             bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1
                                          ) << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                       bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) <<
                         8 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                              bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                            bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                          bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) + 0x20;
        if (uVar26 != 0) {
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
                           (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                            bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                          bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                        bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
        }
        if (uVar22 == 0 && uVar12 == 0) {
          uVar27 = iVar18 + 0x40;
        }
        uVar12 = ((uint)((byte)uVar24 & 1) << 0x1f | uVar20 + 1 >> 1) &
                 ~(uint)(uVar27 == (uVar19 & 0x7f));
        uVar26 = uVar23 >> 1;
        uVar19 = (uint)((byte)uVar23 & 1) << 0x1f | uVar25 >> 1;
      }
      uVar16 = uVar26 + uVar16 * 0x10000 + 0x3fff0000 | uVar11 & 0x80000000;
    }
    break;
  default:
                    /* Unresolved local var: u32 sign_bits@[???]
                       Unresolved local var: usize clsb@[???] */
    iVar18 = 0;
    if ((uVar26 & 0xffff) != 0) {
      iVar14 = uVar11 - 1;
      uVar11 = *(int *)(bits + iVar14 * 4) >> 0x1f;
      iVar18 = 0;
      do {
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
        uVar12 = *(uint *)(bits + iVar14 * 4);
        iVar18 = LZCOUNT(uVar12 ^ uVar11) + iVar18;
        if (uVar12 != uVar11) break;
        bVar28 = iVar14 != 0;
        iVar14 = iVar14 + -1;
      } while (bVar28);
    }
    uVar11 = ((uVar26 & 0xffff) << 3 | 1) - iVar18;
    if (0x73 < uVar11) {
      uVar19 = uVar11 - 0x74;
    }
    uVar11 = uVar19 >> 5;
    if (uVar11 != 0) {
      iVar18 = uVar11 << 2;
      piVar17 = (int *)bits;
      do {
        if (*piVar17 != 0) {
          uVar11 = 1;
          goto LAB_00054930;
        }
        iVar18 = iVar18 + -4;
        piVar17 = piVar17 + 1;
      } while (iVar18 != 0);
    }
    uVar11 = (uint)((*(uint *)(bits + uVar11 * 4) & ~(-1 << (uVar19 & 0x1f))) != 0);
LAB_00054930:
    if ((uVar26 & 0xffff) == 0) {
      bits = 1;
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u3 bit_shift@[???] */
                    /* Unresolved local var: u120 little_val@[???] */
    puVar10 = (ushort *)(bits + (uVar19 >> 3));
    uVar26 = *(uint *)(puVar10 + 5) << 0x10 | *(uint *)(puVar10 + 3) >> 0x10;
    uVar12 = *(uint *)(puVar10 + 1) >> 0x10 | *(uint *)(puVar10 + 3) << 0x10;
    uVar13 = uVar19 & 7;
    uVar22 = uVar12 >> uVar13 | (uVar26 << 1) << (~uVar13 & 0x1f);
    uVar24 = ((uint)*puVar10 | *(uint *)(puVar10 + 1) << 0x10) >> uVar13 |
             (uVar12 << 1) << (uVar13 ^ 0x1f);
    uVar16 = (uint)(byte)puVar10[7] << 0x10 | *(uint *)(puVar10 + 5) >> 0x10;
    uVar12 = uVar16 >> uVar13;
    uVar16 = uVar26 >> uVar13 | (uVar16 << 1) << (uVar13 ^ 0x1f);
    if (4 < uVar13) {
                    /* Unresolved local var: u7 tail_bits@[???]
                       Unresolved local var: u116 tail_truncated@[???] */
      uVar12 = uVar12 | (uint)*(byte *)((int)puVar10 + 0xf) << (0x74 - (uVar19 & 3) & 0x17);
    }
    uVar11 = uVar24 | uVar11;
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((uVar11 == 0 && uVar16 == 0) && (uVar22 == 0 && (uVar12 & 0xfffff) == 0)) {
      local_40 = 0;
      local_3c = 0;
      local_48 = 0;
      local_44 = 0;
    }
    else {
      uVar19 = (int)(uVar12 << 0xc) >> 0x1f;
      uVar20 = uVar11 ^ uVar19;
      uVar26 = uVar22 ^ uVar19;
      uVar27 = uVar20 - uVar19;
      uVar13 = uVar16 ^ uVar19;
      bVar28 = uVar26 - uVar19 < (uint)(uVar19 <= uVar20);
      iVar21 = uVar26 - (uVar19 + (uVar19 > uVar20));
      iVar18 = uVar13 - (uVar19 + (uVar19 >= uVar26 && !bVar28));
      iVar15 = LZCOUNT(uVar27) + 0x20;
      uVar20 = LZCOUNT(iVar18) + 0x20;
      iVar14 = ((int)(uVar12 << 0xc) >> 0xc ^ uVar19) -
               (uVar19 + (uVar13 <= uVar19 && (uint)(uVar19 < uVar26 || bVar28) <= uVar13 - uVar19))
      ;
      if (iVar14 != 0) {
        uVar20 = LZCOUNT(iVar14);
      }
      if (iVar21 != 0) {
        iVar15 = LZCOUNT(iVar21);
      }
      if (iVar18 == 0 && iVar14 == 0) {
        uVar20 = iVar15 + 0x40;
      }
      uVar19 = uVar20 ^ 0x7f;
      if (uVar19 < 0x71) {
                    /* Unresolved local var: u7 shift_amt@[???] */
        local_118[1] = iVar21;
        local_118[3] = iVar14;
        local_118[0] = uVar27;
        local_118[2] = iVar18;
        local_48 = 0x70 - uVar19 & 0x1f;
        uVar16 = local_48 ^ 0x1f;
        iVar18 = -(0x70 - uVar19 >> 3 & 0xc);
        uVar11 = *(uint *)((int)local_118 + iVar18 + 4);
        uVar13 = *(uint *)((int)local_118 + iVar18 + 8);
        local_44 = uVar11 << local_48 | (*(uint *)((int)local_118 + iVar18) >> 1) >> uVar16;
        local_40 = uVar13 << local_48 | (uVar11 >> 1) >> uVar16;
        uVar11 = (*(int *)((int)local_118 + iVar18 + 0xc) << local_48 | (uVar13 >> 1) >> uVar16) ^
                 0x10000;
        local_48 = *(uint *)((int)local_118 + iVar18) << local_48;
      }
      else {
                    /* Unresolved local var: bool exact_tie@[???] */
        local_118[4] = uVar27;
        local_118[6] = iVar18;
        iStack_fc = iVar14;
        uStack_f8 = 0;
        uVar20 = 0xe - uVar20;
        local_ec = 0;
        local_f0 = 0;
        local_f4 = 0;
        local_118[5] = iVar21;
        uVar13 = (uVar20 & 0x7f) >> 5;
        uVar26 = uVar20 & 0x1f;
        uVar25 = uVar26 ^ 0x1f;
        uVar23 = local_118[uVar13 + 6] >> uVar26 | (local_118[uVar13 + 7] << 1) << uVar25;
        uVar27 = local_118[uVar13 + 5] >> uVar26 | (local_118[uVar13 + 6] << 1) << uVar25;
        uVar25 = local_118[uVar13 + 4] >> uVar26 | (local_118[uVar13 + 5] << 1) << uVar25;
        bVar28 = CARRY4(uVar27,(uint)(0xfffffffe < uVar25));
        uVar27 = uVar27 + (0xfffffffe < uVar25);
        bVar3 = (byte)uVar11;
        bVar4 = (byte)(uVar24 >> 8);
        bVar5 = (byte)(uVar24 >> 0x10);
        bVar1 = (byte)(uVar24 >> 0x18);
        uVar24 = uVar23 + bVar28;
        uVar26 = (local_118[uVar13 + 7] >> uVar26 ^ 0x20000) + (uint)CARRY4(uVar23,(uint)bVar28);
        local_44 = uVar27 >> 1 | uVar24 * -0x80000000;
        bVar6 = (byte)uVar22;
        bVar7 = (byte)(uVar22 >> 8);
        bVar8 = (byte)(uVar22 >> 0x10);
        bVar2 = (byte)(uVar22 >> 0x18);
        uVar13 = LZCOUNT((uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1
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
                                          bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) + 0x20;
        if (uVar11 != 0) {
          uVar13 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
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
                           (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                            bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                          bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                        bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
        }
        iVar18 = (int)(uVar12 << 0xc) >> 0xc;
        bVar3 = (byte)iVar18;
        bVar4 = (byte)((uint)iVar18 >> 8);
        cVar9 = (char)((uVar12 << 0xc) >> 0x18);
        bVar5 = cVar9 >> 4;
        bVar1 = cVar9 >> 7;
        bVar6 = (byte)uVar16;
        bVar7 = (byte)(uVar16 >> 8);
        bVar8 = (byte)(uVar16 >> 0x10);
        bVar2 = (byte)(uVar16 >> 0x18);
        iVar18 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
                                          ) << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                                 bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                               bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                             bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1
                                          ) << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                       bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) <<
                         8 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                              bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                            bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                          bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) + 0x20;
        if (uVar16 != 0) {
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
                           (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                            bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                          bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                        bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
        }
        if (uVar11 == 0 && uVar22 == 0) {
          uVar13 = iVar18 + 0x40;
        }
        uVar11 = uVar26 >> 1;
        local_40 = (uint)((byte)uVar26 & 1) << 0x1f | uVar24 >> 1;
        local_48 = ((uint)((byte)uVar27 & 1) << 0x1f | uVar25 + 1 >> 1) &
                   ~(uint)(uVar13 == (uVar20 & 0x7f));
      }
      local_3c = uVar11 + uVar19 * 0x10000 + 0x3fff0000 | (int)(uVar12 << 0xc) >> 0xc & 0x80000000U;
    }
    ldexp__func_48(in_q0,(i32)&local_38);
    uVar19 = local_30;
    uVar12 = local_38;
    uVar13 = local_34;
    uVar16 = uStack_2c;
  }
  *(uint *)a = uVar12;
  *(uint *)(a + 4) = uVar13;
  *(uint *)(a + 8) = uVar19;
  *(uint *)(a + 0xc) = uVar16;
  return;
}

