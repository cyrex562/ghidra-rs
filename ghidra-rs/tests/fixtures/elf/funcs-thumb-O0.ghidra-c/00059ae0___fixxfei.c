
void __fixxfei(u8 *r,usize bits,compiler_rt_f80__struct_2_Abi a)

{
  ushort uVar1;
  byte *pbVar2;
  byte bVar3;
  u8 *puVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  byte bVar8;
  uint uVar9;
  uint uVar10;
  int iVar11;
  ushort *puVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  bool bVar16;
  bool bVar17;
  f80 in_q0;
  uint local_150 [18];
  undefined4 uStack_108;
  undefined4 local_104;
  undefined4 local_100;
  undefined4 local_fc;
  undefined4 local_f8;
  undefined4 local_f4;
  undefined4 uStack_e8;
  undefined4 local_e4;
  undefined4 local_e0;
  undefined4 local_dc;
  undefined4 local_d8;
  undefined4 local_d4;
  undefined4 uStack_c8;
  undefined4 local_c4;
  undefined4 local_c0;
  undefined4 local_bc;
  undefined4 local_b8;
  undefined4 local_b4;
  undefined4 local_b0;
  undefined4 local_ac;
  undefined4 local_a8;
  undefined4 local_a4;
  uint local_a0 [6];
  undefined4 uStack_88;
  undefined4 local_84;
  undefined4 local_80;
  undefined4 local_7c;
  undefined4 local_78;
  undefined4 local_74;
  undefined4 local_70;
  undefined4 local_6c;
  undefined4 local_68;
  undefined4 local_64;
  uint auStack_60 [4];
  ushort local_50 [4];
  uint local_48;
  uint local_44;
  ushort local_40;
  uint local_38;
  uint local_34;
  ushort local_30 [6];
  
                    /* Unresolved local var: u16 byte_size@[???] */
  local_40 = a.exponent;
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar10 = 1;
  }
  else {
    uVar10 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar10) {
      uVar10 = 8;
    }
  }
  local_50[0] = local_40;
  uVar9 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar9 = uVar9 + 1;
  }
  uVar13 = (uVar9 + uVar10) - 1 & -uVar10;
  uVar9 = uVar13 & 0xffff;
  uVar10 = uVar9 >> 2;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f80) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: i65 int@[???] */
  switch(uVar10) {
  case 0:
    return;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???] */
    uVar10 = 0;
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: i32 result@[???] */
    if (0x3ffe < (local_40 & 0x7fff)) {
      uVar10 = (uint)(short)local_40;
      if ((local_40 & 0x7fff) < 0x401e) {
        uStack_108 = 0;
        local_f4 = 0;
        local_f8 = 0;
        local_fc = 0;
        local_100 = 0;
        local_104 = 0;
        uVar13 = (0x3e - uVar10 & 0x7f) >> 5;
        uVar9 = 0x3e - uVar10 & 0x1f;
        uVar9 = local_150[uVar13 + 0x10] >> uVar9 |
                (local_150[uVar13 + 0x11] << 1) << (uVar9 ^ 0x1f);
        if (0x7fffffff < uVar10) {
          uVar9 = -uVar9;
        }
        *(uint *)r = uVar9;
        return;
      }
      uVar10 = (int)uVar10 >> 0xf ^ 0x7fffffff;
    }
    *(uint *)r = uVar10;
    return;
  case 2:
    uVar10 = 0;
    uVar9 = 0;
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: i64 result@[???] */
    if (0x3ffe < (local_40 & 0x7fff)) {
      if ((local_40 & 0x7fff) < 0x403e) {
        uStack_e8 = 0;
        uVar10 = 0x3e - (int)(short)local_40;
        local_d4 = 0;
        local_d8 = 0;
        local_dc = 0;
        local_e0 = 0;
        local_e4 = 0;
        uVar9 = (uVar10 & 0x7f) >> 5;
        uVar10 = uVar10 & 0x1f;
        uVar6 = local_150[uVar9 + 0x19] >> uVar10 |
                (local_150[uVar9 + 0x1a] << 1) << (uVar10 ^ 0x1f);
        uVar13 = local_150[uVar9 + 0x18] >> uVar10 |
                 (local_150[uVar9 + 0x19] << 1) << (uVar10 ^ 0x1f);
        uVar9 = -(uVar6 + (uVar13 != 0));
        uVar10 = -uVar13;
        if ((uint)(int)(short)local_40 < 0x80000000) {
          uVar9 = uVar6;
          uVar10 = uVar13;
        }
        *(uint *)r = uVar10;
        *(uint *)(r + 4) = uVar9;
        return;
      }
      uVar10 = (int)(short)local_40 >> 0xf;
      uVar9 = uVar10 ^ 0x7fffffff;
      uVar10 = ~uVar10;
    }
    *(uint *)r = uVar10;
    *(uint *)(r + 4) = uVar9;
    return;
  case 3:
    uVar6 = 0;
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: i128 result@[???] */
    uVar13 = local_40 & 0x7fff;
    uVar10 = 0;
    uVar9 = 0;
    if (0x3ffe < uVar13) {
      if (uVar13 < 0x407e) {
        if (uVar13 < 0x403e) {
          uVar9 = 0;
          local_b4 = 0;
          uStack_c8 = 0;
          local_b8 = 0;
          local_bc = 0;
          local_c0 = 0;
          local_c4 = 0;
          uVar15 = (0x3e - uVar13 & 0x7f) >> 5;
          uVar10 = 0x3e - uVar13 & 0x1f;
          uVar6 = local_150[uVar15 + 0x21] >> uVar10 |
                  (local_150[uVar15 + 0x22] << 1) << (uVar10 ^ 0x1f);
          uVar10 = local_150[uVar15 + 0x20] >> uVar10 |
                   (local_150[uVar15 + 0x21] << 1) << (uVar10 ^ 0x1f);
        }
        else {
          local_a0[2] = 0;
          local_a0[3] = 0;
          local_a4 = 0;
          uVar15 = uVar13 + 0x42 & 0x1f;
          local_a8 = 0;
          local_ac = 0;
          local_b0 = 0;
          iVar11 = -(uVar13 + 0x42 >> 3 & 0xc);
          uVar10 = *(uint *)((int)local_150 + iVar11 + 0xb0);
          uVar9 = *(uint *)((int)local_150 + iVar11 + 0xb4);
          uVar6 = uVar9 << uVar15 | (uVar10 >> 1) >> (uVar15 ^ 0x1f);
          uVar9 = *(int *)((int)local_150 + iVar11 + 0xb8) << uVar15 |
                  (uVar9 >> 1) >> (uVar15 ^ 0x1f);
          uVar10 = uVar10 << uVar15;
        }
        if (0x7fffffff < (uint)(int)(short)local_40) {
          *(uint *)r = -uVar10;
          *(uint *)(r + 4) = -(uVar6 + (uVar10 != 0));
          *(uint *)(r + 8) = -(uVar9 + ((uint)(uVar10 == 0) <= -uVar6));
          return;
        }
      }
      else {
        uVar6 = ~((int)(short)local_40 >> 0xf);
        uVar10 = uVar6;
        uVar9 = uVar6;
      }
    }
    *(uint *)r = uVar10;
    *(uint *)(r + 4) = uVar6;
    *(uint *)(r + 8) = uVar9;
    return;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[2] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u32[4] low_to_high@[???] */
    uVar6 = 0;
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: i128 result@[???] */
    uVar15 = local_40 & 0x7fff;
    uVar13 = 0;
    uVar9 = 0;
    uVar10 = 0;
    if (0x3ffe < uVar15) {
      if (uVar15 < 0x407e) {
        if (uVar15 < 0x403e) {
          local_74 = 0;
          uStack_88 = 0;
          local_78 = 0;
          local_7c = 0;
          local_80 = 0;
          local_84 = 0;
          uVar7 = (0x3e - uVar15 & 0x7f) >> 5;
          uVar13 = 0x3e - uVar15 & 0x1f;
          uVar15 = uVar13 ^ 0x1f;
          uVar10 = local_150[uVar7 + 0x30] >> uVar13 | (local_150[uVar7 + 0x31] << 1) << uVar15;
          uVar9 = local_150[uVar7 + 0x31] >> uVar13 | (local_150[uVar7 + 0x32] << 1) << uVar15;
          uVar13 = (local_150[uVar7 + 0x32] >> uVar13 | (local_150[uVar7 + 0x33] << 1) << uVar15) &
                   0xffff;
        }
        else {
          local_64 = 0;
          auStack_60[3] = 0;
          auStack_60[2] = 0;
          local_68 = 0;
          local_6c = 0;
          local_70 = 0;
          iVar11 = -(uVar15 + 0x42 >> 3 & 0xc);
          uVar10 = *(uint *)((int)local_150 + iVar11 + 0xf0);
          uVar7 = *(uint *)((int)local_150 + iVar11 + 0xf4);
          uVar13 = *(uint *)((int)local_150 + iVar11 + 0xf8);
          uVar15 = uVar15 + 0x42 & 0x1f;
          uVar5 = uVar15 ^ 0x1f;
          uVar9 = uVar7 << uVar15 | (uVar10 >> 1) >> uVar5;
          uVar6 = *(int *)((int)local_150 + iVar11 + 0xfc) << uVar15 | (uVar13 >> 1) >> uVar5;
          uVar13 = uVar13 << uVar15 | (uVar7 >> 1) >> uVar5;
          uVar10 = uVar10 << uVar15;
        }
        if (0x7fffffff < (uint)(int)(short)local_40) {
          bVar17 = uVar10 == 0;
          uVar10 = -uVar10;
          bVar16 = -uVar9 < (uint)bVar17;
          uVar9 = -(uVar9 + !bVar17);
          uVar15 = -uVar13;
          uVar13 = -(uVar13 + !bVar16);
          uVar6 = -(uVar6 + (bVar16 <= uVar15));
        }
      }
      else {
        uVar13 = ~((int)(short)local_40 >> 0xf);
        uVar6 = (int)(short)local_40 >> 0xf ^ 0x7fffffff;
        uVar9 = uVar13;
        uVar10 = uVar13;
      }
    }
    *(uint *)r = uVar10;
    *(uint *)(r + 4) = uVar9;
    *(uint *)(r + 8) = uVar13;
    *(uint *)(r + 0xc) = uVar6;
    return;
  }
                    /* Unresolved local var: math.frexp.Frexp(f80) result@[???]
                       Unresolved local var: u64 m@[???]
                       Unresolved local var: u15 e@[???] */
  uVar6 = a.exponent & 0x7fff;
  if (uVar6 == 0x7fff) {
    iVar11 = 0;
  }
  else {
    if (uVar6 == 0) {
      if ((uint)a.mantissa == 0 && a.mantissa._4_4_ == 0) {
        iVar11 = 0;
        local_48 = 0;
        local_44 = 0;
      }
      else {
                    /* Unresolved local var: u7 offset@[???]
                       Unresolved local var: u7 shift@[???] */
        iVar11 = LZCOUNT((uint)a.mantissa) + 0x20;
        if (a.mantissa._4_4_ != 0) {
          iVar11 = LZCOUNT(a.mantissa._4_4_);
        }
                    /* Unresolved local var: u7 abs_shift_amt@[???]
                       Unresolved local var: u6 casted_shift_amt@[???]
                       Unresolved local var: bool is_shl@[???] */
        local_48 = (uint)a.mantissa << iVar11;
        local_44 = (uint)a.mantissa >> (0x20U - iVar11 & 0xff) | a.mantissa._4_4_ << iVar11;
        if (-1 < (int)(iVar11 - 0x20U)) {
          local_48 = 0;
          local_44 = (uint)a.mantissa << (iVar11 - 0x20U & 0xff);
        }
        iVar11 = -0x3ffd - iVar11;
        local_40 = local_40 & 0x8000 | 0x3ffe;
      }
      goto LAB_00059d3c;
    }
    local_40 = local_40 & 0x8000 | 0x3ffe;
    iVar11 = uVar6 - 0x3ffe;
  }
  local_48 = (uint)a.mantissa;
  local_44 = a.mantissa._4_4_;
LAB_00059d3c:
  iVar14 = 0x40;
  if (iVar11 == uVar9 * 8) {
    iVar14 = 0x41;
  }
  uVar9 = iVar11 - iVar14;
  if ((int)uVar9 < 1) {
    puVar12 = local_50;
    local_38 = (uint)a.mantissa;
    local_34 = a.mantissa._4_4_;
  }
  else {
    puVar12 = local_30;
    ldexp__func_51(in_q0,(i32)&local_38);
  }
  uVar1 = *puVar12;
  uVar9 = uVar9 & ~((int)uVar9 >> 0x1f);
                    /* Unresolved local var: u80 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i128 result@[???] */
  uVar6 = uVar1 & 0x7fff;
  if (uVar6 < 0x3fff) {
    uVar7 = 0;
    uVar6 = 0;
    uVar15 = 0;
  }
  else if (uVar6 < 0x407e) {
    if (uVar6 < 0x403e) {
      uVar7 = 0;
      local_150[0] = local_38;
      local_150[1] = local_34;
      local_150[2] = 0;
      local_150[7] = 0;
      local_150[6] = 0;
      local_150[5] = 0;
      local_150[4] = 0;
      local_150[3] = 0;
      uVar5 = (0x3e - uVar6 & 0x7f) >> 5;
      uVar6 = 0x3e - uVar6 & 0x1f;
      uVar15 = local_150[uVar5 + 1] >> uVar6 | (local_150[uVar5 + 2] << 1) << (uVar6 ^ 0x1f);
      uVar6 = local_150[uVar5] >> uVar6 | (local_150[uVar5 + 1] << 1) << (uVar6 ^ 0x1f);
    }
    else {
      local_150[0xc] = local_38;
      local_150[0xd] = local_34;
      local_150[0xe] = 0;
      local_150[0xf] = 0;
      local_150[0xb] = 0;
      uVar7 = uVar6 + 0x42 & 0x1f;
      local_150[10] = 0;
      local_150[9] = 0;
      local_150[8] = 0;
      iVar11 = -(uVar6 + 0x42 >> 3 & 0xc);
      uVar6 = *(uint *)((int)local_150 + iVar11 + 0x30);
      uVar5 = *(uint *)((int)local_150 + iVar11 + 0x34);
      uVar15 = uVar5 << uVar7 | (uVar6 >> 1) >> (uVar7 ^ 0x1f);
      uVar6 = uVar6 << uVar7;
      uVar7 = (*(int *)((int)local_150 + iVar11 + 0x38) << uVar7 | (uVar5 >> 1) >> (uVar7 ^ 0x1f)) &
              1;
    }
    if (0x7fffffff < (uint)(int)(short)uVar1) {
      bVar16 = uVar6 == 0;
      uVar6 = -uVar6;
      uVar5 = -uVar15;
      uVar15 = -(uVar15 + !bVar16);
      uVar7 = -(uVar7 + (bVar16 <= uVar5)) & 1;
    }
  }
  else {
    uVar7 = ~((int)(short)uVar1 >> 0xf);
    uVar6 = uVar7;
    uVar15 = uVar7;
  }
                    /* Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: u32 sign_bits@[???] */
  uVar7 = uVar7 & 1;
  uVar5 = uVar9 >> 5;
  if (uVar5 != 0) {
    iVar11 = uVar5 << 2;
    puVar4 = r;
    do {
      puVar4[0] = 0;
      puVar4[1] = 0;
      puVar4[2] = 0;
      puVar4[3] = 0;
      iVar11 = iVar11 + -4;
      puVar4 = puVar4 + 4;
    } while (iVar11 != 0);
  }
  *(uint *)(r + uVar5 * 4) = -uVar7 << (uVar9 & 0x1f);
  if (uVar10 != uVar5 + 1) {
    iVar11 = uVar10 * 4 + uVar5 * -4 + -4;
    puVar4 = r + (uVar5 + 1) * 4;
    do {
      *(uint *)puVar4 = -uVar7;
      iVar11 = iVar11 + -4;
      puVar4 = puVar4 + 4;
    } while (iVar11 != 0);
  }
                    /* Unresolved local var: u8 head@[???]
                       Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u3 store_tail_bits@[???] */
  uVar10 = uVar9 & 7;
  if ((uVar13 & 0xffff) == 0) {
    r = (u8 *)0x1;
  }
  bVar8 = (byte)(uVar7 << uVar10) | (byte)((uVar15 >> 1) >> (~uVar10 & 0x1f));
  pbVar2 = r + (uVar9 >> 3);
  uVar13 = uVar15 << uVar10 | (uVar6 >> 1) >> (uVar10 ^ 0x1f);
  bVar3 = (byte)~uVar9;
  bVar16 = (~uVar9 & 7) != 0;
  iVar11 = uVar6 << uVar10;
                    /* Unresolved local var: u8 tail@[???] */
  if (bVar16) {
    bVar3 = pbVar2[8];
    uVar7 = 0xfffffffe;
  }
  pbVar2[4] = (byte)uVar13;
  if (bVar16) {
    bVar8 = bVar3 & (byte)(uVar7 << uVar10) | bVar8;
  }
  pbVar2[3] = (byte)((uint)iVar11 >> 0x18);
  pbVar2[2] = (byte)((uint)iVar11 >> 0x10);
  pbVar2[1] = (byte)((uint)iVar11 >> 8);
  pbVar2[8] = bVar8;
  *pbVar2 = *pbVar2 & ~(byte)(-1 << uVar10) | (byte)iVar11;
  pbVar2[7] = (byte)(uVar13 >> 0x18);
  pbVar2[6] = (byte)(uVar13 >> 0x10);
  pbVar2[5] = (byte)(uVar13 >> 8);
  return;
}

