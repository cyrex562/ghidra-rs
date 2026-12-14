
void __fixxfei(u8 *r,usize bits,compiler_rt_f80__struct_2_Abi a)

{
  bool bVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  byte *pbVar5;
  byte bVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  int iVar13;
  u8 *puVar14;
  int iVar15;
  uint uVar16;
  uint uVar17;
  uint local_140 [66];
  ushort local_38;
  uint local_30;
  uint local_2c;
  ushort local_28;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar16 = 1;
  }
  else {
    uVar3 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar16 = 8;
    if (uVar3 < 8) {
      uVar16 = uVar3;
    }
  }
  local_38 = a.exponent;
  uVar3 = (uint)(short)local_38;
  uVar16 = (((bits & 0xfff8) >> 3) + (uint)((bits & 7) != 0) + uVar16) - 1 & -uVar16 & 0xffff;
  uVar17 = uVar16 >> 2;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f80) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: i65 int@[???] */
  if (uVar17 < 5) {
    uVar16 = (int)uVar3 >> 0xf;
    switch(uVar17) {
    case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: i32 result@[???] */
      uVar17 = 0;
      if (0x3ffe < (uVar3 & 0x7fff)) {
        if (0x401d < (uVar3 & 0x7fff)) {
          *(uint *)r = uVar16 ^ 0x7fffffff;
          return;
        }
        local_140[0x17] = 0;
        local_140[0x16] = 0;
        local_140[0x15] = 0;
        local_140[0x14] = 0;
        local_140[0x13] = 0;
        local_140[0x12] = 0;
        uVar3 = 0x3e - uVar3;
        uVar16 = uVar3 >> 3 & 0xc;
        uVar16 = *(uint *)((int)local_140 + uVar16 + 0x40) >> (uVar3 & 0x1f) |
                 (*(int *)((int)local_140 + uVar16 + 0x44) << 1) << (uVar3 & 0x1f ^ 0x1f);
        uVar17 = -uVar16;
        if (-1 < (short)local_38) {
          uVar17 = uVar16;
        }
      }
      *(uint *)r = uVar17;
      break;
    case 2:
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: i64 result@[???] */
      uVar17 = 0;
      uVar8 = 0;
      if (0x3ffe < (uVar3 & 0x7fff)) {
        if ((uVar3 & 0x7fff) < 0x403e) {
          local_140[0x1f] = 0;
          local_140[0x1e] = 0;
          local_140[0x1d] = 0;
          local_140[0x1c] = 0;
          local_140[0x1b] = 0;
          local_140[0x1a] = 0;
          uVar3 = 0x3e - uVar3;
          uVar16 = uVar3 >> 3 & 0xc;
          uVar9 = *(uint *)((int)local_140 + uVar16 + 100);
          uVar17 = uVar3 & 0x1f ^ 0x1f;
          uVar8 = *(uint *)((int)local_140 + uVar16 + 0x60) >> (uVar3 & 0x1f) |
                  (uVar9 << 1) << uVar17;
          uVar16 = uVar9 >> (uVar3 & 0x1f) |
                   (*(int *)((int)local_140 + uVar16 + 0x68) << 1) << uVar17;
          uVar17 = -uVar8;
          if (-1 < (short)local_38) {
            uVar17 = uVar8;
          }
          uVar8 = -(uVar16 + (uVar8 != 0));
          if (-1 < (short)local_38) {
            uVar8 = uVar16;
          }
        }
        else {
          uVar17 = ~uVar16;
          uVar8 = uVar16 ^ 0x7fffffff;
        }
      }
      *(uint *)(r + 4) = uVar8;
      *(uint *)r = uVar17;
      break;
    case 3:
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: i128 result@[???] */
      uVar4 = uVar3 & 0x7fff;
      uVar9 = 0;
      uVar17 = 0;
      uVar8 = 0;
      if (0x3ffe < uVar4) {
        if (uVar4 < 0x407e) {
          if (uVar4 < 0x403e) {
            local_140[0x27] = 0;
            local_140[0x26] = 0;
            local_140[0x25] = 0;
            local_140[0x24] = 0;
            local_140[0x23] = 0;
            local_140[0x22] = 0;
            uVar4 = 0x3e - uVar4;
            uVar17 = uVar4 >> 3 & 0xc;
            uVar16 = *(uint *)((int)local_140 + uVar17 + 0x84);
            uVar7 = uVar4 & 0x1f ^ 0x1f;
            uVar9 = 0;
            uVar8 = uVar16 >> (uVar4 & 0x1f) |
                    (*(int *)((int)local_140 + uVar17 + 0x88) << 1) << uVar7;
            uVar17 = *(uint *)((int)local_140 + uVar17 + 0x80) >> (uVar4 & 0x1f) |
                     (uVar16 << 1) << uVar7;
          }
          else {
            uVar4 = uVar4 + 0x42;
            local_140[0x2f] = 0;
            local_140[0x2e] = 0;
            local_140[0x2b] = 0;
            local_140[0x2a] = 0;
            local_140[0x29] = 0;
            local_140[0x28] = 0;
            uVar7 = uVar4 & 0x1f ^ 0x1f;
            iVar15 = -(uVar4 >> 3 & 0xc);
            uVar8 = *(uint *)((int)local_140 + iVar15 + 0xb4);
            uVar16 = *(uint *)((int)local_140 + iVar15 + 0xb0);
            uVar9 = *(int *)((int)local_140 + iVar15 + 0xb8) << (uVar4 & 0x1f) |
                    (uVar8 >> 1) >> uVar7;
            uVar17 = uVar16 << (uVar4 & 0x1f);
            uVar8 = uVar8 << (uVar4 & 0x1f) | (uVar16 >> 1) >> uVar7;
          }
          if ((int)uVar3 < 0) {
            bVar2 = uVar17 != 0;
            uVar17 = -uVar17;
            uVar16 = (uint)(uVar8 != 0);
            if (uVar8 == 0) {
              uVar16 = (uint)bVar2;
            }
            uVar8 = -(uVar8 + bVar2);
            uVar9 = -(uVar9 + uVar16);
          }
        }
        else {
          uVar9 = ~uVar16;
          uVar17 = uVar9;
          uVar8 = uVar9;
        }
      }
      *(uint *)(r + 8) = uVar9;
      *(uint *)(r + 4) = uVar8;
      *(uint *)r = uVar17;
      break;
    case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[2] low_to_high@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: i128 result@[???] */
      uVar7 = uVar3 & 0x7fff;
      uVar17 = 0;
      uVar9 = 0;
      uVar8 = 0;
      uVar4 = 0;
      if (0x3ffe < uVar7) {
        if (uVar7 < 0x407e) {
          if (uVar7 < 0x403e) {
            local_140[0x37] = 0;
            local_140[0x36] = 0;
            local_140[0x35] = 0;
            local_140[0x34] = 0;
            local_140[0x33] = 0;
            local_140[0x32] = 0;
            uVar7 = 0x3e - uVar7;
            uVar4 = uVar7 >> 3 & 0xc;
            uVar16 = uVar7 & 0x1f ^ 0x1f;
            uVar8 = *(uint *)((int)local_140 + uVar4 + 0xc4);
            uVar10 = *(uint *)((int)local_140 + uVar4 + 200);
            uVar9 = 0;
            uVar17 = *(uint *)((int)local_140 + uVar4 + 0xc0) >> (uVar7 & 0x1f) |
                     (uVar8 << 1) << uVar16;
            uVar8 = uVar8 >> (uVar7 & 0x1f) | (uVar10 << 1) << uVar16;
            uVar4 = (uVar10 >> (uVar7 & 0x1f) |
                    (*(int *)((int)local_140 + uVar4 + 0xcc) << 1) << uVar16) & 0xffff;
          }
          else {
            uVar7 = uVar7 + 0x42;
            local_140[0x3f] = 0;
            local_140[0x3e] = 0;
            local_140[0x3b] = 0;
            local_140[0x3a] = 0;
            local_140[0x39] = 0;
            local_140[0x38] = 0;
            uVar10 = uVar7 & 0x1f ^ 0x1f;
            iVar15 = -(uVar7 >> 3 & 0xc);
            uVar8 = *(uint *)((int)local_140 + iVar15 + 0xf4);
            uVar9 = *(uint *)((int)local_140 + iVar15 + 0xf8);
            uVar16 = *(uint *)((int)local_140 + iVar15 + 0xf0);
            uVar4 = uVar9 << (uVar7 & 0x1f) | (uVar8 >> 1) >> uVar10;
            uVar17 = uVar16 << (uVar7 & 0x1f);
            uVar9 = *(int *)((int)local_140 + iVar15 + 0xfc) << (uVar7 & 0x1f) |
                    (uVar9 >> 1) >> uVar10;
            uVar8 = uVar8 << (uVar7 & 0x1f) | (uVar16 >> 1) >> uVar10;
          }
          if ((int)uVar3 < 0) {
            bVar2 = uVar17 != 0;
            uVar16 = -uVar4;
            bVar1 = uVar4 != 0;
            uVar17 = -uVar17;
            uVar3 = (uint)(uVar8 != 0);
            if (uVar8 == 0) {
              uVar3 = (uint)bVar2;
            }
            uVar4 = uVar16 - uVar3;
            uVar8 = -(uVar8 + bVar2);
            uVar9 = -(uVar9 + bVar1 + (uint)(uVar16 < uVar3));
          }
        }
        else {
          uVar17 = ~uVar16;
          uVar9 = uVar16 ^ 0x7fffffff;
          uVar8 = uVar17;
          uVar4 = uVar17;
        }
      }
      *(uint *)(r + 0xc) = uVar9;
      *(uint *)(r + 8) = uVar4;
      *(uint *)(r + 4) = uVar8;
      *(uint *)r = uVar17;
    }
  }
  else {
                    /* Unresolved local var: math.frexp.Frexp(f80) result@[???]
                       Unresolved local var: u64 m@[???]
                       Unresolved local var: u15 e@[???] */
    uVar8 = uVar3 & 0x7fff;
    local_140[0x40] = (uint)a.mantissa;
    local_140[0x41] = a.mantissa._4_4_;
    if (uVar8 == 0x7fff) {
      iVar15 = 0;
    }
    else if (uVar8 == 0) {
      if ((uint)a.mantissa == 0 && a.mantissa._4_4_ == 0) {
        iVar15 = 0;
        local_140[0x40] = 0;
        local_140[0x41] = 0;
      }
      else {
                    /* Unresolved local var: u7 offset@[???]
                       Unresolved local var: u7 shift@[???] */
                    /* Unresolved local var: u7 abs_shift_amt@[???]
                       Unresolved local var: u6 casted_shift_amt@[???]
                       Unresolved local var: bool is_shl@[???] */
        uVar8 = LZCOUNT((uint)a.mantissa) + 0x20;
        if (a.mantissa._4_4_ != 0) {
          uVar8 = LZCOUNT(a.mantissa._4_4_);
        }
        iVar15 = -0x3ffd - uVar8;
        uVar9 = (uint)a.mantissa << (uVar8 & 0x1f);
        local_140[0x40] = uVar9;
        local_140[0x41] =
             a.mantissa._4_4_ << (uVar8 & 0x1f) | ((uint)a.mantissa >> 1) >> ((uVar8 ^ 0x1f) & 0x1f)
        ;
        if ((uVar8 & 0x20) != 0) {
          local_140[0x40] = 0;
          local_140[0x41] = uVar9;
        }
        local_38 = local_38 & 0x8000 | 0x3ffe;
      }
    }
    else {
      iVar15 = uVar8 - 0x3ffe;
      local_38 = local_38 & 0x8000 | 0x3ffe;
    }
    uVar8 = iVar15 == uVar16 << 3 | 0x40;
    uVar9 = iVar15 - uVar8;
    if (0 < (int)uVar9) {
      ldexp__func_42((f80)CONCAT28((short)uVar8,CONCAT44(local_140 + 0x40,&local_30)),
                     local_140[0x40]);
      uVar3 = (uint)local_28;
      a.mantissa._4_4_ = local_2c;
      a.mantissa._0_4_ = local_30;
    }
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i128 result@[???] */
    uVar8 = uVar3 & 0x7fff;
    if ((int)uVar9 < 1) {
      uVar9 = 0;
    }
    if (uVar8 < 0x3fff) {
      uVar4 = 0;
      uVar7 = 0;
      uVar10 = 0;
    }
    else if (uVar8 < 0x407e) {
      if (uVar8 < 0x403e) {
        local_140[0] = (uint)a.mantissa;
        local_140[1] = a.mantissa._4_4_;
        local_140[7] = 0;
        local_140[6] = 0;
        local_140[5] = 0;
        local_140[4] = 0;
        local_140[3] = 0;
        local_140[2] = 0;
        uVar8 = 0x3e - uVar8;
        uVar4 = uVar8 >> 3 & 0xc;
        uVar11 = *(uint *)((int)local_140 + uVar4 + 4);
        uVar12 = uVar8 & 0x1f ^ 0x1f;
        uVar10 = 0;
        uVar7 = uVar11 >> (uVar8 & 0x1f) | (*(int *)((int)local_140 + uVar4 + 8) << 1) << uVar12;
        uVar4 = *(uint *)((int)local_140 + uVar4) >> (uVar8 & 0x1f) | (uVar11 << 1) << uVar12;
      }
      else {
        uVar8 = uVar8 + 0x42;
        local_140[0xc] = (uint)a.mantissa;
        local_140[0xd] = a.mantissa._4_4_;
        local_140[0xf] = 0;
        local_140[0xe] = 0;
        local_140[0xb] = 0;
        local_140[10] = 0;
        local_140[9] = 0;
        local_140[8] = 0;
        uVar11 = uVar8 & 0x1f ^ 0x1f;
        iVar15 = -(uVar8 >> 3 & 0xc);
        uVar10 = *(uint *)((int)local_140 + iVar15 + 0x34);
        uVar4 = *(uint *)((int)local_140 + iVar15 + 0x30);
        uVar7 = uVar10 << (uVar8 & 0x1f) | (uVar4 >> 1) >> uVar11;
        uVar10 = (*(int *)((int)local_140 + iVar15 + 0x38) << (uVar8 & 0x1f) |
                 (uVar10 >> 1) >> uVar11) & 1;
        uVar4 = uVar4 << (uVar8 & 0x1f);
      }
      if ((short)uVar3 < 0) {
        bVar2 = uVar4 != 0;
        uVar4 = -uVar4;
        uVar3 = (uint)(uVar7 != 0);
        if (uVar7 == 0) {
          uVar3 = (uint)bVar2;
        }
        uVar7 = -(uVar7 + bVar2);
        uVar10 = uVar10 - uVar3 & 1;
      }
    }
    else {
      uVar4 = ~((int)(short)uVar3 >> 0xf);
      uVar7 = uVar4;
      uVar10 = uVar4;
    }
                    /* Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: u32 sign_bits@[???] */
    uVar3 = uVar9 >> 5;
    iVar15 = -(uVar10 & 1);
    if (uVar3 != 0) {
      iVar13 = uVar3 << 2;
      puVar14 = r;
      do {
        puVar14[0] = 0;
        puVar14[1] = 0;
        puVar14[2] = 0;
        puVar14[3] = 0;
        iVar13 = iVar13 + -4;
        puVar14 = puVar14 + 4;
      } while (iVar13 != 0);
    }
    *(int *)(r + uVar3 * 4) = iVar15 << (uVar9 & 0x1f);
    if (uVar17 != uVar3 + 1) {
      puVar14 = r + (uVar3 + 1) * 4;
      iVar13 = uVar17 * 4 + uVar3 * -4 + -4;
      do {
        *(int *)puVar14 = iVar15;
        iVar13 = iVar13 + -4;
        puVar14 = puVar14 + 4;
      } while (iVar13 != 0);
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u8 head@[???] */
    uVar3 = uVar9 & 7;
    if (uVar16 == 0) {
      r = (u8 *)0x1;
    }
    uVar16 = uVar7 << uVar3 | (uVar4 >> 1) >> (uVar3 ^ 0x1f);
    pbVar5 = r + (uVar9 >> 3);
    bVar6 = (byte)((uVar10 & 1) << uVar3) | (byte)((uVar7 >> 1) >> (~uVar3 & 0x1f));
    iVar15 = uVar4 << uVar3;
    if (uVar3 != 7) {
                    /* Unresolved local var: u8 tail@[???] */
      bVar6 = pbVar5[8] & (byte)(-2 << uVar3) | bVar6;
    }
    pbVar5[8] = bVar6;
    pbVar5[4] = (byte)uVar16;
    pbVar5[3] = (byte)((uint)iVar15 >> 0x18);
    pbVar5[2] = (byte)((uint)iVar15 >> 0x10);
    pbVar5[1] = (byte)((uint)iVar15 >> 8);
    pbVar5[7] = (byte)(uVar16 >> 0x18);
    pbVar5[6] = (byte)(uVar16 >> 0x10);
    pbVar5[5] = (byte)(uVar16 >> 8);
    *pbVar5 = *pbVar5 & ~(byte)(-1 << uVar3) | (byte)iVar15;
  }
  return;
}

