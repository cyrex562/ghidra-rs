
void __fixtfei(u8 *r,usize bits,compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  bool bVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  byte *pbVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  int iVar11;
  byte bVar12;
  uint uVar13;
  u8 *puVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  undefined1 x [16];
  uint local_160 [4];
  i32 in_stack_fffffeb0;
  uint local_130 [63];
  uint local_34;
  uint local_30;
  uint local_2c;
  uint local_28;
  uint local_24;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar17 = 1;
  }
  else {
    uVar8 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar17 = 8;
    if (uVar8 < 8) {
      uVar17 = uVar8;
    }
  }
  local_130[0x3a] = (uint)a.hi;
  uVar8 = a.hi._4_4_;
  uVar17 = (((bits & 0xfff8) >> 3) + (uint)((bits & 7) != 0) + uVar17) - 1 & -uVar17 & 0xffff;
  uVar18 = uVar17 >> 2;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f128) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: i114 int@[???] */
  if (uVar18 < 5) {
    uVar17 = (int)uVar8 >> 0x1f;
    switch(uVar18) {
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
      uVar18 = (uVar8 & 0x7fffffff) >> 0x10;
      uVar3 = 0;
      if (0x3ffe < uVar18) {
        if (uVar18 - 0x401e < 0xffffffe1) {
          *(uint *)r = uVar17 ^ 0x7fffffff;
          return;
        }
        local_130[0xe] = local_130[0x3a];
        local_130[0x13] = 0;
        local_130[0x12] = 0;
        local_130[0x11] = 0;
        local_130[0x10] = 0;
        uVar18 = 0x6f - (uVar8 >> 0x10);
        local_130[0xf] = uVar8 & 0xffff | 0x10000;
        uVar17 = uVar18 >> 3 & 0xc;
        uVar17 = *(uint *)((int)local_130 + uVar17 + 0x30) >> (uVar18 & 0x1f) |
                 (*(int *)((int)local_130 + uVar17 + 0x34) << 1) << (uVar18 & 0x1f ^ 0x1f);
        uVar3 = -uVar17;
        if (-1 < (int)uVar8) {
          uVar3 = uVar17;
        }
      }
      *(uint *)r = uVar3;
      break;
    case 2:
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: i64 result@[???] */
      uVar18 = (uVar8 & 0x7fffffff) >> 0x10;
      uVar3 = 0;
      uVar9 = 0;
      if (0x3ffe < uVar18) {
        if (uVar18 - 0x403e < 0xffffffc1) {
          uVar3 = ~uVar17;
          uVar9 = uVar17 ^ 0x7fffffff;
        }
        else {
          local_130[0x16] = local_130[0x3a];
          local_130[0x1b] = 0;
          local_130[0x1a] = 0;
          local_130[0x19] = 0;
          local_130[0x18] = 0;
          uVar13 = 0x6f - (uVar8 >> 0x10);
          local_130[0x17] = uVar8 & 0xffff | 0x10000;
          uVar17 = uVar13 >> 3 & 0xc;
          uVar3 = uVar13 & 0x1f ^ 0x1f;
          uVar9 = *(uint *)((int)local_130 + uVar17 + 0x54);
          uVar18 = *(uint *)((int)local_130 + uVar17 + 0x50) >> (uVar13 & 0x1f) |
                   (uVar9 << 1) << uVar3;
          uVar17 = uVar9 >> (uVar13 & 0x1f) |
                   (*(int *)((int)local_130 + uVar17 + 0x58) << 1) << uVar3;
          uVar3 = -uVar18;
          if (-1 < (int)uVar8) {
            uVar3 = uVar18;
          }
          uVar9 = -(uVar17 + (uVar18 != 0));
          if (-1 < (int)uVar8) {
            uVar9 = uVar17;
          }
        }
      }
      *(uint *)(r + 4) = uVar9;
      *(uint *)r = uVar3;
      break;
    case 3:
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: i128 result@[???] */
      uVar18 = (uVar8 & 0x7fffffff) >> 0x10;
      uVar13 = 0;
      uVar3 = 0;
      uVar9 = 0;
      if (0x3ffe < uVar18) {
        if (uVar18 - 0x407e < 0xffffff81) {
          uVar13 = ~uVar17;
          uVar3 = uVar13;
          uVar9 = uVar13;
        }
        else {
          if (uVar18 < 0x406f) {
            local_130[0x1e] = local_130[0x3a];
            local_130[0x23] = 0;
            local_130[0x22] = 0;
            local_130[0x21] = 0;
            local_130[0x20] = 0;
            uVar15 = 0x6f - (uVar8 >> 0x10);
            local_130[0x1f] = uVar8 & 0xffff | 0x10000;
            uVar17 = uVar15 >> 3 & 0xc;
            uVar3 = uVar15 & 0x1f ^ 0x1f;
            uVar18 = *(uint *)((int)local_130 + uVar17 + 0x78);
            uVar16 = *(uint *)((int)local_130 + uVar17 + 0x74);
            uVar13 = uVar18 >> (uVar15 & 0x1f) |
                     (*(int *)((int)local_130 + uVar17 + 0x7c) << 1) << uVar3;
            uVar9 = uVar16 >> (uVar15 & 0x1f) | (uVar18 << 1) << uVar3;
            uVar3 = *(uint *)((int)local_130 + uVar17 + 0x70) >> (uVar15 & 0x1f) |
                    (uVar16 << 1) << uVar3;
          }
          else {
            local_130[0x2a] = local_130[0x3a];
            uVar18 = (uVar8 >> 0x10) + 0x11;
            local_130[0x2b] = uVar8 & 0xffff;
            local_130[0x27] = 0;
            local_130[0x26] = 0;
            local_130[0x25] = 0;
            local_130[0x24] = 0;
            uVar15 = uVar18 & 0x1f ^ 0x1f;
            iVar10 = -(uVar18 >> 3 & 0xc);
            uVar9 = *(uint *)((int)local_130 + iVar10 + 0xa4);
            uVar17 = *(uint *)((int)local_130 + iVar10 + 0xa0);
            uVar13 = *(int *)((int)local_130 + iVar10 + 0xa8) << (uVar18 & 0x1f) |
                     (uVar9 >> 1) >> uVar15;
            uVar3 = uVar17 << (uVar18 & 0x1f);
            uVar9 = uVar9 << (uVar18 & 0x1f) | (uVar17 >> 1) >> uVar15;
          }
          if ((int)uVar8 < 0) {
            bVar1 = uVar3 != 0;
            uVar3 = -uVar3;
            uVar17 = (uint)(uVar9 != 0);
            if (uVar9 == 0) {
              uVar17 = (uint)bVar1;
            }
            uVar9 = -(uVar9 + bVar1);
            uVar13 = -(uVar13 + uVar17);
          }
        }
      }
      *(uint *)(r + 8) = uVar13;
      *(uint *)(r + 4) = uVar9;
      *(uint *)r = uVar3;
      break;
    case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[2] low_to_high@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: i128 result@[???] */
      uVar18 = (uVar8 & 0x7fffffff) >> 0x10;
      uVar15 = 0;
      uVar13 = 0;
      uVar3 = 0;
      uVar9 = 0;
      if (0x3ffe < uVar18) {
        if (uVar18 - 0x407e < 0xffffff81) {
          uVar15 = ~uVar17;
          uVar13 = uVar17 ^ 0x7fffffff;
          uVar3 = uVar15;
          uVar9 = uVar15;
        }
        else {
          local_130[0x3b] = uVar8 & 0xffff | 0x10000;
          if (uVar18 < 0x406f) {
            local_130[0x2f] = local_130[0x3b];
            local_130[0x2e] = local_130[0x3a];
            local_130[0x33] = 0;
            local_130[0x32] = 0;
            local_130[0x31] = 0;
            local_130[0x30] = 0;
            uVar17 = 0x6f - (uVar8 >> 0x10);
            uVar18 = uVar17 >> 3 & 0xc;
            uVar3 = uVar17 & 0x1f ^ 0x1f;
            uVar15 = *(uint *)((int)local_130 + uVar18 + 0xb8);
            uVar16 = *(uint *)((int)local_130 + uVar18 + 0xb4);
            uVar4 = *(uint *)((int)local_130 + uVar18 + 0xbc);
            uVar13 = uVar4 >> (uVar17 & 0x1f);
            uVar9 = uVar16 >> (uVar17 & 0x1f) | (uVar15 << 1) << uVar3;
            uVar15 = uVar15 >> (uVar17 & 0x1f) | (uVar4 << 1) << uVar3;
            uVar3 = *(uint *)((int)local_130 + uVar18 + 0xb0) >> (uVar17 & 0x1f) |
                    (uVar16 << 1) << uVar3;
          }
          else {
            uVar18 = (uVar8 >> 0x10) + 0x11;
            local_130[0x37] = 0;
            local_130[0x36] = 0;
            local_130[0x35] = 0;
            local_130[0x34] = 0;
            uVar16 = uVar18 & 0x1f ^ 0x1f;
            iVar10 = -(uVar18 >> 3 & 0xc);
            uVar9 = *(uint *)((int)local_130 + iVar10 + 0xe4);
            uVar3 = *(uint *)((int)local_130 + iVar10 + 0xe8);
            uVar17 = *(uint *)((int)local_130 + iVar10 + 0xe0);
            uVar13 = *(int *)((int)local_130 + iVar10 + 0xec) << (uVar18 & 0x1f) |
                     (uVar3 >> 1) >> uVar16;
            uVar15 = uVar3 << (uVar18 & 0x1f) | (uVar9 >> 1) >> uVar16;
            uVar3 = uVar17 << (uVar18 & 0x1f);
            uVar9 = uVar9 << (uVar18 & 0x1f) | (uVar17 >> 1) >> uVar16;
          }
          if ((int)uVar8 < 0) {
            bVar1 = uVar3 != 0;
            uVar17 = -uVar15;
            bVar2 = uVar15 != 0;
            uVar3 = -uVar3;
            uVar8 = (uint)(uVar9 != 0);
            if (uVar9 == 0) {
              uVar8 = (uint)bVar1;
            }
            uVar15 = uVar17 - uVar8;
            uVar9 = -(uVar9 + bVar1);
            uVar13 = -(uVar13 + bVar2 + (uint)(uVar17 < uVar8));
          }
        }
      }
      *(uint *)(r + 0xc) = uVar13;
      *(uint *)(r + 8) = uVar15;
      *(uint *)(r + 4) = uVar9;
      *(uint *)r = uVar3;
    }
  }
  else {
                    /* Unresolved local var: math.frexp.Frexp(f128) result@[???]
                       Unresolved local var: u15 e@[???] */
    uVar3 = (uVar8 & 0x7fffffff) >> 0x10;
    local_130[0x3d] = a.lo._4_4_;
    local_130[0x3e] = local_130[0x3a];
    local_130[0x3c] = (uint)a.lo;
    local_34 = uVar8;
    if (uVar3 == 0x7fff) {
      iVar10 = 0;
      if (((uint)a.lo == 0 && local_130[0x3a] == 0) && (a.lo._4_4_ == 0 && (uVar8 & 0xffff) == 0)) {
        local_130[0x3d] = 0;
      }
      if (((uint)a.lo == 0 && local_130[0x3a] == 0) && (a.lo._4_4_ == 0 && (uVar8 & 0xffff) == 0)) {
        local_130[0x3c] = 0;
      }
    }
    else if (uVar3 == 0) {
      if (((uint)a.lo == 0 && local_130[0x3a] == 0) && (a.lo._4_4_ == 0 && (uVar8 & 0xffff) == 0)) {
        iVar10 = 0;
        local_130[0x3d] = 0;
        local_130[0x3c] = 0;
      }
      else {
                    /* Unresolved local var: u7 offset@[???]
                       Unresolved local var: u7 shift@[???] */
                    /* Unresolved local var: bool is_shl@[???] */
        local_130[10] = local_130[0x3a];
        local_130[0xb] = uVar8;
        local_130[7] = 0;
        local_130[6] = 0;
        local_130[5] = 0;
        local_130[4] = 0;
        uVar13 = uVar8 << 0x10 | local_130[0x3a] >> 0x10;
        uVar9 = a.lo._4_4_ << 0x10 | (uint)a.lo >> 0x10;
        uVar3 = LZCOUNT(local_130[0x3a] << 0x10 | a.lo._4_4_ >> 0x10) + 0x20;
        if (uVar13 != 0) {
          uVar3 = LZCOUNT(uVar13);
        }
        iVar10 = LZCOUNT((uint)a.lo << 0x10) + 0x20;
        if (uVar9 != 0) {
          iVar10 = LZCOUNT(uVar9);
        }
        uVar9 = iVar10 + 0x40;
        if ((a.lo._4_4_ | local_130[0x3a]) >> 0x10 != 0 || ((local_130[0x3a] | uVar8) & 0xffff) != 0
           ) {
          uVar9 = uVar3;
        }
        uVar3 = uVar9 + 1;
        iVar10 = -0x3ffe - uVar9;
        bVar1 = 0x6e < (uVar9 & 0x7f);
        uVar9 = uVar3 & 0x1f ^ 0x1f;
        iVar11 = -(uVar3 >> 3 & 0xc);
        uVar13 = *(uint *)((int)local_130 + iVar11 + 0x28);
        uVar16 = *(int *)((int)local_130 + iVar11 + 0x2c) << (uVar3 & 0x1f) | (uVar13 >> 1) >> uVar9
        ;
        uVar15 = *(uint *)((int)local_130 + iVar11 + 0x24);
        if (bVar1) {
          uVar16 = 0;
        }
        local_130[0x3e] = uVar13 << (uVar3 & 0x1f) | (uVar15 >> 1) >> uVar9;
        local_130[0x3c] = *(uint *)((int)local_130 + iVar11 + 0x20);
        if (bVar1) {
          local_130[0x3e] = 0;
        }
        local_130[0x3d] = uVar15 << (uVar3 & 0x1f) | (local_130[0x3c] >> 1) >> uVar9;
        local_130[0x3c] = local_130[0x3c] << (uVar3 & 0x1f);
        if (bVar1) {
          local_130[0x3d] = 0;
        }
        local_34 = uVar8 & 0x80000000 | uVar16 & 0xffff | 0x3ffe0000;
        if (bVar1) {
          local_130[0x3c] = 0;
        }
      }
    }
    else {
      iVar10 = (uVar8 >> 0x10 & 0x7fff) - 0x3ffe;
      local_34 = uVar8 & 0x8000ffff | 0x3ffe0000;
    }
    x._8_4_ = (iVar10 == uVar17 << 3) + 0x71;
    uVar3 = iVar10 - x._8_4_;
    if (0 < (int)uVar3) {
      x._4_4_ = local_130 + 0x3c;
      x._0_4_ = &local_30;
      x._12_4_ = (uint)a.lo;
      ldexp__func_39((f128)x,in_stack_fffffeb0);
      uVar8 = local_24;
      local_130[0x3a] = local_28;
      a.lo._4_4_ = local_2c;
      a.lo._0_4_ = local_30;
    }
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i128 result@[???] */
    uVar9 = (uVar8 & 0x7fffffff) >> 0x10;
    if ((int)uVar3 < 1) {
      uVar3 = 0;
    }
    if (uVar9 < 0x3fff) {
      uVar15 = 0;
      uVar9 = 0;
      uVar16 = 0;
      uVar13 = 0;
    }
    else if (uVar9 - 0x407e < 0xffffff81) {
      uVar15 = ~((int)uVar8 >> 0x1f);
      uVar9 = uVar15;
      uVar16 = uVar15;
      uVar13 = uVar15;
    }
    else {
      local_130[3] = uVar8 & 0xffff | 0x10000;
      if (uVar9 < 0x406f) {
        local_160[3] = local_130[3];
        local_160[2] = local_130[0x3a];
        local_160[0] = (uint)a.lo;
        local_160[1] = a.lo._4_4_;
        uVar4 = 0x6f - (uVar8 >> 0x10);
        uVar9 = uVar4 >> 3 & 0xc;
        uVar13 = uVar4 & 0x1f ^ 0x1f;
        uVar6 = *(uint *)((int)local_160 + uVar9 + 8);
        uVar7 = *(uint *)((int)local_160 + uVar9 + 4);
        uVar15 = *(uint *)((int)local_160 + uVar9 + 0xc);
        uVar9 = *(uint *)((int)local_160 + uVar9) >> (uVar4 & 0x1f) | (uVar7 << 1) << uVar13;
        uVar16 = uVar6 >> (uVar4 & 0x1f) | (uVar15 << 1) << uVar13;
        uVar13 = uVar7 >> (uVar4 & 0x1f) | (uVar6 << 1) << uVar13;
        uVar15 = uVar15 >> (uVar4 & 0x1f);
      }
      else {
        local_130[1] = a.lo._4_4_;
        uVar4 = (uVar8 >> 0x10) + 0x11;
        local_130[2] = local_130[0x3a];
        local_130[0] = (uint)a.lo;
        uVar7 = uVar4 & 0x1f ^ 0x1f;
        iVar10 = -(uVar4 >> 3 & 0xc);
        uVar6 = *(uint *)((int)local_130 + iVar10 + 4);
        uVar13 = *(uint *)((int)local_130 + iVar10 + 8);
        uVar9 = *(uint *)((int)local_130 + iVar10) << (uVar4 & 0x1f);
        uVar16 = uVar13 << (uVar4 & 0x1f) | (uVar6 >> 1) >> uVar7;
        uVar15 = *(int *)((int)local_130 + iVar10 + 0xc) << (uVar4 & 0x1f) | (uVar13 >> 1) >> uVar7;
        uVar13 = uVar6 << (uVar4 & 0x1f) | (*(uint *)((int)local_130 + iVar10) >> 1) >> uVar7;
      }
      if ((int)uVar8 < 0) {
        bVar1 = uVar9 != 0;
        uVar8 = -uVar16;
        bVar2 = uVar16 != 0;
        uVar9 = -uVar9;
        uVar4 = (uint)(uVar13 != 0);
        if (uVar13 == 0) {
          uVar4 = (uint)bVar1;
        }
        uVar16 = uVar8 - uVar4;
        uVar13 = -(uVar13 + bVar1);
        uVar15 = -(uVar15 + bVar2 + (uint)(uVar8 < uVar4));
      }
    }
                    /* Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: u32 sign_bits@[???] */
    uVar8 = uVar3 >> 5;
    iVar10 = (int)(uVar15 << 0xe) >> 0x1f;
    if (uVar8 != 0) {
      iVar11 = uVar8 << 2;
      puVar14 = r;
      do {
        puVar14[0] = 0;
        puVar14[1] = 0;
        puVar14[2] = 0;
        puVar14[3] = 0;
        iVar11 = iVar11 + -4;
        puVar14 = puVar14 + 4;
      } while (iVar11 != 0);
    }
    *(int *)(r + uVar8 * 4) = iVar10 << (uVar3 & 0x1f);
    if (uVar18 != uVar8 + 1) {
      puVar14 = r + (uVar8 + 1) * 4;
      iVar11 = uVar18 * 4 + uVar8 * -4 + -4;
      do {
        *(int *)puVar14 = iVar10;
        iVar11 = iVar11 + -4;
        puVar14 = puVar14 + 4;
      } while (iVar11 != 0);
    }
                    /* Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u8 head@[???] */
    uVar8 = uVar3 & 7;
    if (uVar17 == 0) {
      r = (u8 *)0x1;
    }
    iVar10 = uVar9 << uVar8;
    pbVar5 = r + (uVar3 >> 3);
    uVar17 = uVar16 << uVar8 | (uVar13 >> 1) >> (~uVar8 & 0x1f);
    uVar9 = uVar13 << uVar8 | (uVar9 >> 1) >> (uVar8 ^ 0x1f);
    uVar13 = (uVar15 & 0x3ffff) << uVar8;
    uVar18 = uVar13 | (uVar16 >> 1) >> (uVar8 ^ 0x1f);
    bVar12 = (byte)(uVar13 >> 0x10);
    if (uVar8 != 6) {
      if (uVar8 == 7) {
                    /* Unresolved local var: u7 tail_len@[???] */
        pbVar5[0xf] = pbVar5[0xf] & 0xfe | (byte)((uVar15 & 0x20000) >> 0x11);
      }
      else {
                    /* Unresolved local var: u8 tail@[???] */
        bVar12 = pbVar5[0xe] & (byte)(-2 << (uVar3 + 1 & 7)) | bVar12;
      }
    }
    pbVar5[0xe] = bVar12;
    pbVar5[4] = (byte)uVar9;
    pbVar5[3] = (byte)((uint)iVar10 >> 0x18);
    pbVar5[2] = (byte)((uint)iVar10 >> 0x10);
    pbVar5[1] = (byte)((uint)iVar10 >> 8);
    pbVar5[8] = (byte)uVar17;
    pbVar5[7] = (byte)(uVar9 >> 0x18);
    pbVar5[6] = (byte)(uVar9 >> 0x10);
    pbVar5[5] = (byte)(uVar9 >> 8);
    pbVar5[0xc] = (byte)uVar18;
    pbVar5[0xb] = (byte)(uVar17 >> 0x18);
    pbVar5[10] = (byte)(uVar17 >> 0x10);
    pbVar5[9] = (byte)(uVar17 >> 8);
    pbVar5[0xd] = (byte)(uVar18 >> 8);
    *pbVar5 = *pbVar5 & ~(byte)(-1 << uVar8) | (byte)iVar10;
  }
  return;
}

