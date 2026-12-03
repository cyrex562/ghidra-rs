
void __fixunsxfei(u8 *r,usize bits,compiler_rt_f80__struct_2_Abi a)

{
  u8 *puVar1;
  ushort uVar2;
  uint *puVar3;
  uint uVar4;
  undefined4 uVar5;
  ushort *puVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  byte bVar11;
  uint uVar12;
  int iVar13;
  uint uVar14;
  uint local_110 [10];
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
  undefined4 uStack_a8;
  undefined4 local_a4;
  undefined4 local_a0;
  undefined4 local_9c;
  undefined4 local_98;
  undefined4 local_94;
  undefined4 local_90;
  undefined4 local_8c;
  undefined4 local_88;
  undefined4 local_84;
  uint local_80 [6];
  undefined4 local_68;
  undefined4 local_64;
  undefined4 local_60;
  undefined4 local_5c;
  undefined4 local_58;
  undefined4 local_54;
  undefined4 local_50;
  undefined4 local_4c;
  undefined4 local_48;
  undefined4 local_44;
  uint auStack_40 [4];
  ushort local_30 [4];
  ushort local_28 [4];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar8 = 1;
  }
  else {
    uVar8 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar8) {
      uVar8 = 8;
    }
  }
  uVar2 = a.exponent;
  local_30[0] = uVar2;
  uVar12 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar12 = uVar12 + 1;
  }
  uVar12 = (uVar12 + uVar8) - 1 & -uVar8;
  uVar8 = uVar12 & 0xffff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f80) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: u64 int@[???] */
  switch(uVar8 >> 2) {
  case 0:
    return;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???] */
    uVar8 = 0;
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 result@[???] */
    if (((-1 < (short)uVar2) && (0x3ffe < (uVar2 & 0x7fff))) &&
       (uVar8 = 0xffffffff, (uVar2 & 0x7fff) < 0x401f)) {
      uVar8 = 0x3e - (int)(short)uVar2;
      local_d4 = 0;
      uStack_e8 = 0;
      local_d8 = 0;
      local_dc = 0;
      local_e0 = 0;
      local_e4 = 0;
      uVar12 = (uVar8 & 0x7f) >> 5;
      uVar8 = uVar8 & 0x1f;
      uVar8 = local_110[uVar12 + 8] >> uVar8 | (local_110[uVar12 + 9] << 1) << (uVar8 ^ 0x1f);
    }
    *(uint *)r = uVar8;
    return;
  case 2:
    break;
  case 3:
    uVar8 = 0;
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: u128 result@[???] */
    if ((short)uVar2 < 0) {
      r[0] = 0;
      r[1] = 0;
      r[2] = 0;
      r[3] = 0;
      r[4] = 0;
      r[5] = 0;
      r[6] = 0;
      r[7] = 0;
      r[8] = 0;
      r[9] = 0;
      r[10] = 0;
      r[0xb] = 0;
      return;
    }
    uVar12 = (int)(short)uVar2 & 0x7fff;
    uVar14 = 0;
    uVar5 = 0;
    if (0x3ffe < uVar12) {
      uVar8 = 0xffffffff;
      uVar14 = 0xffffffff;
      uVar5 = 0xffffffff;
      if (uVar12 < 0x407f) {
        if (0x403d < uVar12) {
          local_80[2] = 0;
          local_80[3] = 0;
          local_84 = 0;
          uVar8 = uVar12 + 0x42 & 0x1f;
          local_88 = 0;
          local_8c = 0;
          local_90 = 0;
          iVar13 = -(uVar12 + 0x42 >> 3 & 0xc);
          uVar12 = *(uint *)((int)local_110 + iVar13 + 0x90);
          uVar14 = *(uint *)((int)local_110 + iVar13 + 0x94);
          iVar13 = *(int *)((int)local_110 + iVar13 + 0x98);
          *(uint *)r = uVar12 << uVar8;
          *(uint *)(r + 4) = uVar14 << uVar8 | (uVar12 >> 1) >> (uVar8 ^ 0x1f);
          *(uint *)(r + 8) = iVar13 << uVar8 | (uVar14 >> 1) >> (uVar8 ^ 0x1f);
          return;
        }
        uVar5 = 0;
        local_94 = 0;
        uStack_a8 = 0;
        local_98 = 0;
        local_9c = 0;
        local_a0 = 0;
        local_a4 = 0;
        uVar9 = (0x3e - uVar12 & 0x7f) >> 5;
        uVar8 = 0x3e - uVar12 & 0x1f;
        uVar14 = local_110[uVar9 + 0x19] >> uVar8 | (local_110[uVar9 + 0x1a] << 1) << (uVar8 ^ 0x1f)
        ;
        uVar8 = local_110[uVar9 + 0x18] >> uVar8 | (local_110[uVar9 + 0x19] << 1) << (uVar8 ^ 0x1f);
      }
    }
    *(uint *)r = uVar8;
    *(uint *)(r + 4) = uVar14;
    *(undefined4 *)(r + 8) = uVar5;
    return;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[2] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u32[4] low_to_high@[???] */
    uVar8 = 0;
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: u128 result@[???] */
    if ((short)uVar2 < 0) {
      uVar14 = 0;
      uVar12 = 0;
      uVar9 = 0;
    }
    else {
      uVar7 = (int)(short)uVar2 & 0x7fff;
      uVar14 = 0;
      uVar12 = 0;
      uVar9 = 0;
      if (0x3ffe < uVar7) {
        uVar8 = 0xffffffff;
        uVar14 = 0xffffffff;
        uVar12 = 0xffffffff;
        uVar9 = 0xffffffff;
        if (uVar7 < 0x407f) {
          if (uVar7 < 0x403e) {
            uVar12 = 0;
            local_54 = 0;
            local_58 = 0;
            local_5c = 0;
            local_60 = 0;
            local_64 = 0;
            local_68 = 0;
            uVar9 = (0x3e - uVar7 & 0x7f) >> 5;
            uVar8 = 0x3e - uVar7 & 0x1f;
            uVar14 = local_110[uVar9 + 0x29] >> uVar8 |
                     (local_110[uVar9 + 0x2a] << 1) << (uVar8 ^ 0x1f);
            uVar8 = local_110[uVar9 + 0x28] >> uVar8 |
                    (local_110[uVar9 + 0x29] << 1) << (uVar8 ^ 0x1f);
            uVar9 = 0;
          }
          else {
            local_44 = 0;
            auStack_40[3] = 0;
            auStack_40[2] = 0;
            local_48 = 0;
            local_4c = 0;
            local_50 = 0;
            iVar13 = -(uVar7 + 0x42 >> 3 & 0xc);
            uVar8 = *(uint *)((int)local_110 + iVar13 + 0xd0);
            uVar10 = *(uint *)((int)local_110 + iVar13 + 0xd4);
            uVar12 = *(uint *)((int)local_110 + iVar13 + 0xd8);
            uVar7 = uVar7 + 0x42 & 0x1f;
            uVar4 = uVar7 ^ 0x1f;
            uVar14 = uVar10 << uVar7 | (uVar8 >> 1) >> uVar4;
            uVar9 = *(int *)((int)local_110 + iVar13 + 0xdc) << uVar7 | (uVar12 >> 1) >> uVar4;
            uVar12 = uVar12 << uVar7 | (uVar10 >> 1) >> uVar4;
            uVar8 = uVar8 << uVar7;
          }
        }
      }
    }
    *(uint *)r = uVar8;
    *(uint *)(r + 4) = uVar14;
    *(uint *)(r + 8) = uVar12;
    *(uint *)(r + 0xc) = uVar9;
    return;
  default:
                    /* Unresolved local var: math.frexp.Frexp(f80) result@[???]
                       Unresolved local var: u64 m@[???]
                       Unresolved local var: u15 e@[???] */
    puVar6 = local_30;
    uVar9 = a.exponent & 0x7fff;
    uVar14 = 0;
    if (uVar9 - 1 < 0x7ffe) {
      uVar14 = uVar9;
      if (uVar9 < 0x403f) {
        uVar14 = 0x403e;
      }
      uVar14 = uVar14 + 0x7fffbfc2 & 0x7fffffff;
      if (0x403e < uVar9) {
        puVar6 = local_28;
                    /* Unresolved local var: u80 mantissa_mask@[???]
                       Unresolved local var: i32 exponent@[???] */
        local_28[0] = uVar2 & 0x8000 | 0x403e;
      }
    }
    uVar9 = 0;
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: u64 result@[???] */
    if ((short)*puVar6 < 0) {
      uVar7 = 0;
    }
    else {
      uVar10 = (int)(short)*puVar6 & 0x7fff;
      uVar7 = 0;
      if (0x3ffe < uVar10) {
        uVar7 = 0xffffffff;
        uVar9 = 0xffffffff;
        if ((uVar10 - 0x3fff < 0x40) &&
           (uVar7 = a.mantissa._4_4_, uVar9 = (uint)a.mantissa, uVar10 - 0x3fff != 0x3f)) {
          local_110[2] = 0;
          local_110[7] = 0;
          local_110[6] = 0;
          local_110[5] = 0;
          local_110[4] = 0;
          local_110[3] = 0;
          uVar4 = (0x3e - uVar10 & 0x7f) >> 5;
          uVar9 = 0x3e - uVar10 & 0x1f;
          uVar7 = local_110[uVar4 + 1] >> uVar9 | (local_110[uVar4 + 2] << 1) << (uVar9 ^ 0x1f);
          uVar9 = local_110[uVar4] >> uVar9 | (local_110[uVar4 + 1] << 1) << (uVar9 ^ 0x1f);
        }
      }
    }
    if ((uVar12 & 0xffff) == 0) {
      r = (u8 *)0x1;
    }
    else {
      uVar12 = 0;
      do {
        puVar1 = r + uVar12;
        puVar1[0] = 0;
        puVar1[1] = 0;
        puVar1[2] = 0;
        puVar1[3] = 0;
        uVar12 = uVar12 + 4;
      } while (uVar8 != uVar12);
    }
                    /* Unresolved local var: u8 head@[???]
                       Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u3 store_tail_bits@[???] */
    puVar3 = (uint *)(r + (uVar14 >> 3));
    uVar14 = uVar14 & 7;
    if (uVar14 != 0) {
                    /* Unresolved local var: u6 tail_len@[DW_OP_reg1(r1)] */
      uVar8 = -uVar14 & 0x3f;
      bVar11 = (byte)(uVar9 >> uVar8) | (byte)(uVar7 << (0x20 - uVar8 & 0xff));
      if (-1 < (int)(uVar8 - 0x20)) {
        bVar11 = (byte)(uVar7 >> (uVar8 - 0x20 & 0xff));
      }
      *(byte *)(puVar3 + 2) = (byte)puVar3[2] & (byte)(-1 << uVar14) | bVar11;
    }
    *puVar3 = (uint)(byte)*puVar3 & ~(-1 << uVar14) | uVar9 << uVar14;
    puVar3[1] = uVar7 << uVar14 | (uVar9 >> 1) >> (uVar14 ^ 0x1f);
    return;
  }
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: u64 result@[???] */
  if ((short)uVar2 < 0) {
    r[0] = 0;
    r[1] = 0;
    r[2] = 0;
    r[3] = 0;
    r[4] = 0;
    r[5] = 0;
    r[6] = 0;
    r[7] = 0;
    return;
  }
  uVar14 = (int)(short)uVar2 & 0x7fff;
  uVar8 = 0;
  uVar12 = 0;
  if (0x3ffe < uVar14) {
    uVar8 = 0xffffffff;
    uVar12 = 0xffffffff;
    if (uVar14 - 0x3fff < 0x40) {
      if (uVar14 - 0x3fff != 0x3f) {
        local_b4 = 0;
        uStack_c8 = 0;
        local_b8 = 0;
        local_bc = 0;
        local_c0 = 0;
        local_c4 = 0;
        uVar12 = (0x3e - uVar14 & 0x7f) >> 5;
        uVar8 = 0x3e - uVar14 & 0x1f;
        uVar14 = local_110[uVar12 + 0x11];
        uVar9 = local_110[uVar12 + 0x12];
        *(uint *)r = local_110[uVar12 + 0x10] >> uVar8 | (uVar14 << 1) << (uVar8 ^ 0x1f);
        *(uint *)(r + 4) = uVar14 >> uVar8 | (uVar9 << 1) << (uVar8 ^ 0x1f);
        return;
      }
      uVar8 = (uint)a.mantissa;
      uVar12 = a.mantissa._4_4_;
    }
  }
  *(uint *)r = uVar8;
  *(uint *)(r + 4) = uVar12;
  return;
}

