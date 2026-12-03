
void __fixtfei(u8 *r,usize bits,compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  byte *pbVar1;
  uint uVar2;
  byte bVar3;
  uint uVar4;
  uint uVar5;
  u8 *puVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  int iVar16;
  bool bVar17;
  bool bVar18;
  f128 in_q0;
  uint local_168 [4];
  undefined4 local_158;
  undefined4 local_154;
  undefined4 local_150;
  undefined4 local_14c;
  undefined4 local_148;
  undefined4 local_144;
  undefined4 local_140;
  undefined4 local_13c;
  uint local_138 [15];
  uint local_fc;
  undefined4 local_f8;
  undefined4 local_f4;
  undefined4 local_f0;
  undefined4 local_ec;
  uint uStack_e0;
  uint local_dc;
  undefined4 local_d8;
  undefined4 local_d4;
  undefined4 local_d0;
  undefined4 local_cc;
  uint uStack_c0;
  uint local_bc;
  undefined4 local_b8;
  undefined4 local_b4;
  undefined4 local_b0;
  undefined4 local_ac;
  undefined4 local_a8;
  undefined4 local_a4;
  undefined4 local_a0;
  undefined4 local_9c;
  uint local_98 [6];
  uint uStack_80;
  uint local_7c;
  undefined4 local_78;
  undefined4 local_74;
  undefined4 local_70;
  undefined4 local_6c;
  undefined4 local_68;
  undefined4 local_64;
  undefined4 local_60;
  undefined4 local_5c;
  uint local_58 [7];
  uint local_3c;
  uint local_38;
  uint local_34;
  uint local_30;
  uint local_2c;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar7 = 1;
  }
  else {
    uVar7 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar7) {
      uVar7 = 8;
    }
  }
  uVar12 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar12 = uVar12 + 1;
  }
  uVar2 = a.hi._4_4_;
  local_138[2] = (uint)a.hi;
  uVar13 = (uVar12 + uVar7) - 1 & -uVar7;
  uVar12 = uVar13 & 0xffff;
  uVar7 = uVar12 >> 2;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f128) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: i114 int@[???] */
  if (uVar7 < 5) {
    uVar12 = (int)uVar2 >> 0x1f;
    switch(uVar7) {
    case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: i32 result@[???] */
      uVar13 = (uVar2 & 0x7fffffff) >> 0x10;
      uVar7 = 0;
      if (0x3ffe < uVar13) {
        if (0xffffffdf < uVar13 - 0x401e && uVar13 != 0x3ffe) {
          local_fc = uVar2 & 0xffff | 0x10000;
          uVar7 = 0x6f - (uVar2 >> 0x10);
          local_ec = 0;
          local_f0 = 0;
          local_f4 = 0;
          local_f8 = 0;
          local_138[0xe] = local_138[2];
          uVar12 = (uVar7 & 0x7f) >> 5;
          uVar7 = uVar7 & 0x1f;
          uVar7 = local_168[uVar12 + 0x18] >> uVar7 |
                  (local_168[uVar12 + 0x19] << 1) << (uVar7 ^ 0x1f);
          if (0x7fffffff < uVar2) {
            uVar7 = -uVar7;
          }
          *(uint *)r = uVar7;
          return;
        }
        uVar7 = uVar12 ^ 0x7fffffff;
      }
      *(uint *)r = uVar7;
      return;
    case 2:
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: i64 result@[???] */
      uVar13 = (uVar2 & 0x7fffffff) >> 0x10;
      uVar8 = 0;
      uVar7 = 0;
      if (0x3ffe < uVar13) {
        if (0xffffffbf < uVar13 - 0x403e && uVar13 != 0x3ffe) {
          local_dc = uVar2 & 0xffff | 0x10000;
          uVar7 = 0x6f - (uVar2 >> 0x10);
          local_cc = 0;
          local_d0 = 0;
          local_d4 = 0;
          local_d8 = 0;
          uStack_e0 = local_138[2];
          uVar12 = (uVar7 & 0x7f) >> 5;
          uVar7 = uVar7 & 0x1f;
          uVar13 = local_168[uVar12 + 0x20] >> uVar7 |
                   (local_168[uVar12 + 0x21] << 1) << (uVar7 ^ 0x1f);
          uVar8 = local_168[uVar12 + 0x21] >> uVar7 |
                  (local_168[uVar12 + 0x22] << 1) << (uVar7 ^ 0x1f);
          uVar12 = -(uVar8 + (uVar13 != 0));
          uVar7 = -uVar13;
          if (uVar2 < 0x80000000) {
            uVar12 = uVar8;
            uVar7 = uVar13;
          }
          *(uint *)r = uVar7;
          *(uint *)(r + 4) = uVar12;
          return;
        }
        uVar8 = ~uVar12;
        uVar7 = uVar12 ^ 0x7fffffff;
      }
      *(uint *)r = uVar8;
      *(uint *)(r + 4) = uVar7;
      return;
    case 3:
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: i128 result@[???] */
      uVar15 = (uVar2 & 0x7fffffff) >> 0x10;
      uVar7 = 0;
      uVar13 = 0;
      uVar8 = 0;
      if (0x3ffe < uVar15) {
        if (uVar15 - 0x407e < 0xffffff80 || uVar15 == 0x3ffe) {
          uVar7 = ~uVar12;
          uVar13 = uVar7;
          uVar8 = uVar7;
        }
        else {
          if (uVar15 < 0x406f) {
            uVar7 = 0x6f - (uVar2 >> 0x10);
            local_bc = uVar2 & 0xffff | 0x10000;
            local_ac = 0;
            local_b0 = 0;
            local_b4 = 0;
            local_b8 = 0;
            uStack_c0 = local_138[2];
            uVar12 = (uVar7 & 0x7f) >> 5;
            uVar7 = uVar7 & 0x1f;
            uVar15 = uVar7 ^ 0x1f;
            uVar8 = local_168[uVar12 + 0x2a] >> uVar7 | (local_168[uVar12 + 0x2b] << 1) << uVar15;
            uVar13 = local_168[uVar12 + 0x29] >> uVar7 | (local_168[uVar12 + 0x2a] << 1) << uVar15;
            uVar7 = local_168[uVar12 + 0x28] >> uVar7 | (local_168[uVar12 + 0x29] << 1) << uVar15;
          }
          else {
            uVar7 = (uVar2 >> 0x10) + 0x11;
            local_98[3] = uVar2 & 0xffff;
            local_9c = 0;
            local_a0 = 0;
            uVar12 = uVar7 & 0x1f;
            local_a4 = 0;
            local_a8 = 0;
            local_98[2] = local_138[2];
            iVar10 = -(uVar7 >> 3 & 0xc);
            uVar7 = *(uint *)((int)local_168 + iVar10 + 0xd0);
            uVar8 = *(uint *)((int)local_168 + iVar10 + 0xd4);
            uVar13 = uVar8 << uVar12 | (uVar7 >> 1) >> (uVar12 ^ 0x1f);
            uVar8 = *(int *)((int)local_168 + iVar10 + 0xd8) << uVar12 |
                    (uVar8 >> 1) >> (uVar12 ^ 0x1f);
            uVar7 = uVar7 << uVar12;
          }
          if (0x7fffffff < uVar2) {
            *(uint *)r = -uVar7;
            *(uint *)(r + 4) = -(uVar13 + (uVar7 != 0));
            *(uint *)(r + 8) = -(uVar8 + ((uint)(uVar7 == 0) <= -uVar13));
            return;
          }
        }
      }
      *(uint *)r = uVar7;
      *(uint *)(r + 4) = uVar13;
      *(uint *)(r + 8) = uVar8;
      return;
    case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[2] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: i128 result@[???] */
      uVar4 = (uVar2 & 0x7fffffff) >> 0x10;
      uVar7 = 0;
      uVar13 = 0;
      uVar15 = 0;
      uVar8 = 0;
      if (0x3ffe < uVar4) {
        if (uVar4 - 0x407e < 0xffffff80 || uVar4 == 0x3ffe) {
          uVar13 = uVar12 ^ 0x7fffffff;
          uVar7 = ~uVar12;
          uVar15 = uVar7;
          uVar8 = uVar7;
        }
        else {
          local_58[3] = uVar2 & 0xffff | 0x10000;
          if (uVar4 < 0x406f) {
            uVar7 = 0x6f - (uVar2 >> 0x10);
            local_6c = 0;
            local_70 = 0;
            local_74 = 0;
            local_78 = 0;
            uStack_80 = local_138[2];
            local_7c = local_58[3];
            uVar12 = (uVar7 & 0x7f) >> 5;
            uVar7 = uVar7 & 0x1f;
            uVar4 = uVar7 ^ 0x1f;
            uVar15 = local_168[uVar12 + 0x3a] >> uVar7 | (local_168[uVar12 + 0x3b] << 1) << uVar4;
            uVar8 = local_168[uVar12 + 0x39] >> uVar7 | (local_168[uVar12 + 0x3a] << 1) << uVar4;
            uVar13 = local_168[uVar12 + 0x3b] >> uVar7;
            uVar7 = local_168[uVar12 + 0x38] >> uVar7 | (local_168[uVar12 + 0x39] << 1) << uVar4;
          }
          else {
            uVar7 = (uVar2 >> 0x10) + 0x11;
            local_5c = 0;
            local_60 = 0;
            uVar12 = uVar7 & 0x1f;
            local_64 = 0;
            uVar5 = uVar12 ^ 0x1f;
            local_68 = 0;
            local_58[2] = local_138[2];
            iVar10 = -(uVar7 >> 3 & 0xc);
            uVar7 = *(uint *)((int)local_168 + iVar10 + 0x110);
            uVar4 = *(uint *)((int)local_168 + iVar10 + 0x114);
            uVar15 = *(uint *)((int)local_168 + iVar10 + 0x118);
            uVar8 = uVar4 << uVar12 | (uVar7 >> 1) >> uVar5;
            uVar13 = *(int *)((int)local_168 + iVar10 + 0x11c) << uVar12 | (uVar15 >> 1) >> uVar5;
            uVar7 = uVar7 << uVar12;
            uVar15 = uVar15 << uVar12 | (uVar4 >> 1) >> uVar5;
          }
          if (0x7fffffff < uVar2) {
            bVar18 = uVar7 == 0;
            uVar7 = -uVar7;
            bVar17 = -uVar8 < (uint)bVar18;
            uVar8 = -(uVar8 + !bVar18);
            uVar12 = -uVar15;
            uVar15 = -(uVar15 + !bVar17);
            uVar13 = -(uVar13 + (bVar17 <= uVar12));
          }
        }
      }
      *(uint *)r = uVar7;
      *(uint *)(r + 4) = uVar8;
      *(uint *)(r + 8) = uVar15;
      *(uint *)(r + 0xc) = uVar13;
      return;
    }
  }
  else {
                    /* Unresolved local var: math.frexp.Frexp(f128) result@[???]
                       Unresolved local var: u15 e@[???] */
    uVar8 = (uVar2 & 0x7fffffff) >> 0x10;
    local_58[6] = local_138[2];
    local_3c = uVar2;
    if (uVar8 == 0x7fff) {
      iVar10 = 0;
      local_58[5] = 0;
      local_58[4] = 0;
      if (((uint)a.lo != 0 || local_138[2] != 0) || (a.lo._4_4_ != 0 || (uVar2 & 0xffff) != 0)) {
        local_58[5] = a.lo._4_4_;
        local_58[4] = (uint)a.lo;
      }
    }
    else if (uVar8 == 0) {
      if (((uint)a.lo == 0 && local_138[2] == 0) && (a.lo._4_4_ == 0 && (uVar2 & 0xffff) == 0)) {
        iVar10 = 0;
        local_58[5] = 0;
        local_58[4] = 0;
      }
      else {
                    /* Unresolved local var: u7 offset@[???]
                       Unresolved local var: u7 shift@[???] */
        iVar10 = LZCOUNT((uint)a.lo << 0x10) + 0x20;
        uVar15 = LZCOUNT(local_138[2] << 0x10 | a.lo._4_4_ >> 0x10) + 0x20;
        uVar8 = uVar2 << 0x10 | local_138[2] >> 0x10;
        if (uVar8 != 0) {
          uVar15 = LZCOUNT(uVar8);
        }
        uVar8 = a.lo._4_4_ << 0x10 | (uint)a.lo >> 0x10;
        if (uVar8 != 0) {
          iVar10 = LZCOUNT(uVar8);
        }
                    /* Unresolved local var: bool is_shl@[???] */
        local_138[10] = local_138[2];
        uVar8 = 0;
        if ((a.lo._4_4_ | local_138[2]) >> 0x10 == 0 && ((local_138[2] | uVar2) & 0xffff) == 0) {
          uVar15 = iVar10 + 0x40;
        }
        local_138[7] = 0;
        local_138[6] = 0;
        local_138[5] = 0;
        local_138[4] = 0;
        local_138[0xb] = uVar2;
        iVar10 = -(uVar15 + 1 >> 3 & 0xc);
        uVar11 = *(uint *)((int)local_168 + iVar10 + 0x50);
        uVar9 = *(uint *)((int)local_168 + iVar10 + 0x54);
        uVar4 = *(uint *)((int)local_168 + iVar10 + 0x58);
        uVar5 = uVar15 + 1 & 0x1f;
        bVar17 = (uVar15 & 0x7f) < 0x6f;
        local_58[4] = 0;
        if (bVar17) {
          local_58[4] = uVar11 << uVar5;
        }
        uVar14 = uVar5 ^ 0x1f;
        local_58[5] = 0;
        local_58[6] = 0;
        if (bVar17) {
          local_58[5] = uVar9 << uVar5 | (uVar11 >> 1) >> uVar14;
        }
        if (bVar17) {
          local_58[6] = uVar4 << uVar5 | (uVar9 >> 1) >> uVar14;
        }
        if (bVar17) {
          uVar8 = *(int *)((int)local_168 + iVar10 + 0x5c) << uVar5 | (uVar4 >> 1) >> uVar14;
        }
        iVar10 = -0x3ffe - uVar15;
        local_3c = uVar2 & 0x80000000 | uVar8 & 0xffff | 0x3ffe0000;
      }
    }
    else {
      iVar10 = (uVar2 >> 0x10 & 0x7fff) - 0x3ffe;
      local_58[5] = a.lo._4_4_;
      local_58[4] = (uint)a.lo;
      local_3c = uVar2 & 0x8000ffff | 0x3ffe0000;
    }
    iVar16 = 0x71;
    if (iVar10 == uVar12 * 8) {
      iVar16 = 0x72;
    }
    uVar12 = iVar10 - iVar16;
    if ((int)uVar12 < 1) {
      local_34 = a.lo._4_4_;
      local_38 = (uint)a.lo;
    }
    else {
      ldexp__func_48(in_q0,(i32)&local_38);
      uVar2 = local_2c;
      local_138[2] = local_30;
    }
    uVar12 = uVar12 & ~((int)uVar12 >> 0x1f);
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: i128 result@[???] */
    uVar8 = (uVar2 & 0x7fffffff) >> 0x10;
    if (uVar8 < 0x3fff) {
      uVar8 = 0;
      uVar15 = 0;
      uVar5 = 0;
      uVar4 = 0;
    }
    else if (uVar8 - 0x407e < 0xffffff80 || uVar8 == 0x3ffe) {
      uVar8 = ~((int)uVar2 >> 0x1f);
      uVar15 = uVar8;
      uVar5 = uVar8;
      uVar4 = uVar8;
    }
    else {
      local_138[3] = uVar2 & 0xffff | 0x10000;
      if (uVar8 < 0x406f) {
        uVar15 = 0x6f - (uVar2 >> 0x10);
        local_168[0] = local_38;
        local_14c = 0;
        local_150 = 0;
        local_154 = 0;
        local_158 = 0;
        local_168[1] = local_34;
        local_168[2] = local_138[2];
        local_168[3] = local_138[3];
        uVar9 = (uVar15 & 0x7f) >> 5;
        uVar15 = uVar15 & 0x1f;
        uVar8 = uVar15 ^ 0x1f;
        uVar5 = local_168[uVar9 + 2] >> uVar15 | (local_168[uVar9 + 3] << 1) << uVar8;
        uVar4 = local_168[uVar9 + 1] >> uVar15 | (local_168[uVar9 + 2] << 1) << uVar8;
        uVar8 = local_168[uVar9] >> uVar15 | (local_168[uVar9 + 1] << 1) << uVar8;
        uVar15 = local_168[uVar9 + 3] >> uVar15;
      }
      else {
        uVar8 = (uVar2 >> 0x10) + 0x11;
        local_13c = 0;
        local_140 = 0;
        local_144 = 0;
        local_148 = 0;
        local_138[0] = local_38;
        local_138[1] = local_34;
        uVar9 = uVar8 & 0x1f;
        uVar14 = uVar9 ^ 0x1f;
        iVar10 = -(uVar8 >> 3 & 0xc);
        uVar8 = *(uint *)((int)local_168 + iVar10 + 0x30);
        uVar5 = *(uint *)((int)local_168 + iVar10 + 0x34);
        uVar11 = *(uint *)((int)local_168 + iVar10 + 0x38);
        uVar4 = uVar5 << uVar9 | (uVar8 >> 1) >> uVar14;
        uVar15 = *(int *)((int)local_168 + iVar10 + 0x3c) << uVar9 | (uVar11 >> 1) >> uVar14;
        uVar5 = uVar11 << uVar9 | (uVar5 >> 1) >> uVar14;
        uVar8 = uVar8 << uVar9;
      }
      if (0x7fffffff < uVar2) {
        bVar18 = uVar8 == 0;
        uVar8 = -uVar8;
        bVar17 = -uVar4 < (uint)bVar18;
        uVar4 = -(uVar4 + !bVar18);
        uVar2 = -uVar5;
        uVar5 = -(uVar5 + !bVar17);
        uVar15 = -(uVar15 + (bVar17 <= uVar2));
      }
    }
                    /* Unresolved local var: usize exponent_limb@[???] */
    iVar10 = (int)(uVar15 << 0xe) >> 0x1f;
    uVar2 = uVar12 >> 5;
    if (uVar2 != 0) {
      iVar16 = uVar2 << 2;
      puVar6 = r;
      do {
        puVar6[0] = 0;
        puVar6[1] = 0;
        puVar6[2] = 0;
        puVar6[3] = 0;
        iVar16 = iVar16 + -4;
        puVar6 = puVar6 + 4;
      } while (iVar16 != 0);
    }
    *(int *)(r + uVar2 * 4) = iVar10 << (uVar12 & 0x1f);
    if (uVar7 != uVar2 + 1) {
      iVar16 = uVar7 * 4 + uVar2 * -4 + -4;
      puVar6 = r + (uVar2 + 1) * 4;
      do {
        *(int *)puVar6 = iVar10;
        iVar16 = iVar16 + -4;
        puVar6 = puVar6 + 4;
      } while (iVar16 != 0);
    }
                    /* Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u8 head@[???]
                       Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 store_tail_bits@[???] */
    uVar9 = uVar12 & 7;
    uVar2 = uVar5 << uVar9 | (uVar4 >> 1) >> (~uVar9 & 0x1f);
    uVar4 = uVar4 << uVar9 | (uVar8 >> 1) >> (uVar9 ^ 0x1f);
    iVar10 = uVar8 << uVar9;
    uVar7 = (uVar15 & 0x3ffff) << uVar9;
    uVar8 = uVar7 | (uVar5 >> 1) >> (uVar9 ^ 0x1f);
    if ((uVar13 & 0xffff) == 0) {
      r = (u8 *)0x1;
    }
    pbVar1 = r + (uVar12 >> 3);
    bVar3 = (byte)(uVar7 >> 0x10);
    if (uVar9 != 6) {
      if (uVar9 == 7) {
                    /* Unresolved local var: u7 tail_len@[???] */
        pbVar1[0xf] = pbVar1[0xf] & 0xfe | (byte)((uVar15 & 0x20000) >> 0x11);
      }
      else {
                    /* Unresolved local var: u8 tail@[???] */
        bVar3 = pbVar1[0xe] & (byte)(-2 << (uVar12 + 1 & 7)) | bVar3;
      }
    }
    pbVar1[0xe] = bVar3;
    pbVar1[3] = (byte)((uint)iVar10 >> 0x18);
    pbVar1[2] = (byte)((uint)iVar10 >> 0x10);
    pbVar1[1] = (byte)((uint)iVar10 >> 8);
    pbVar1[7] = (byte)(uVar4 >> 0x18);
    pbVar1[6] = (byte)(uVar4 >> 0x10);
    pbVar1[5] = (byte)(uVar4 >> 8);
    pbVar1[0xb] = (byte)(uVar2 >> 0x18);
    pbVar1[8] = (byte)uVar2;
    pbVar1[9] = (byte)(uVar2 >> 8);
    pbVar1[4] = (byte)uVar4;
    *pbVar1 = *pbVar1 & ~(byte)(-1 << uVar9) | (byte)iVar10;
    pbVar1[0xc] = (byte)uVar8;
    pbVar1[10] = (byte)(uVar2 >> 0x10);
    pbVar1[0xd] = (byte)(uVar8 >> 8);
  }
  return;
}

