
void __fixunstfei(u8 *r,usize bits,compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  uint uVar1;
  u8 *puVar2;
  int iVar3;
  byte *pbVar4;
  uint uVar5;
  byte bVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint local_108 [64];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar5 = 1;
  }
  else {
    uVar8 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar5 = 8;
    if (uVar8 < 8) {
      uVar5 = uVar8;
    }
  }
  uVar9 = a.hi._4_4_;
  uVar8 = (((bits & 0xfff8) >> 3) + (uint)((bits & 7) != 0) + uVar5) - 1 & -uVar5;
  local_108[0xe] = (uint)a.hi;
  uVar5 = uVar8 & 0xffff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f128) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: u113 int@[???] */
  switch(uVar5 >> 2) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: u32 result@[???] */
    uVar5 = 0;
    if (((-1 < (int)uVar9) && (uVar8 = (uVar9 & 0x7fffffff) >> 0x10, 0x3ffe < uVar8)) &&
       (uVar5 = 0xffffffff, 0xffffffdf < uVar8 - 0x401f)) {
      local_108[0x12] = local_108[0xe];
      local_108[0x17] = 0;
      local_108[0x16] = 0;
      local_108[0x15] = 0;
      local_108[0x14] = 0;
      uVar8 = 0x6f - (uVar9 >> 0x10);
      local_108[0x13] = uVar9 & 0xffff | 0x10000;
      uVar5 = uVar8 >> 3 & 0xc;
      uVar5 = *(uint *)((int)local_108 + uVar5 + 0x40) >> (uVar8 & 0x1f) |
              (*(int *)((int)local_108 + uVar5 + 0x44) << 1) << (uVar8 & 0x1f ^ 0x1f);
    }
    *(uint *)r = uVar5;
    break;
  case 2:
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: u64 result@[???] */
    uVar5 = 0;
    if ((int)uVar9 < 0) {
      uVar8 = 0;
    }
    else {
      uVar11 = (uVar9 & 0x7fffffff) >> 0x10;
      uVar8 = 0;
      if (0x3ffe < uVar11) {
        uVar5 = 0xffffffff;
        uVar8 = 0xffffffff;
        if (0xffffffbf < uVar11 - 0x403f) {
          local_108[0x1a] = local_108[0xe];
          local_108[0x1f] = 0;
          local_108[0x1e] = 0;
          local_108[0x1d] = 0;
          local_108[0x1c] = 0;
          uVar10 = 0x6f - (uVar9 >> 0x10);
          local_108[0x1b] = uVar9 & 0xffff | 0x10000;
          uVar5 = uVar10 >> 3 & 0xc;
          uVar11 = uVar10 & 0x1f ^ 0x1f;
          uVar9 = *(uint *)((int)local_108 + uVar5 + 100);
          uVar8 = uVar9 >> (uVar10 & 0x1f) |
                  (*(int *)((int)local_108 + uVar5 + 0x68) << 1) << uVar11;
          uVar5 = *(uint *)((int)local_108 + uVar5 + 0x60) >> (uVar10 & 0x1f) |
                  (uVar9 << 1) << uVar11;
        }
      }
    }
    *(uint *)(r + 4) = uVar8;
    *(uint *)r = uVar5;
    break;
  case 3:
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: u128 result@[???] */
    uVar5 = 0;
    if ((int)uVar9 < 0) {
      uVar11 = 0;
      uVar8 = 0;
    }
    else {
      uVar10 = (uVar9 & 0x7fffffff) >> 0x10;
      uVar11 = 0;
      uVar8 = 0;
      if (0x3ffe < uVar10) {
        uVar5 = 0xffffffff;
        uVar11 = 0xffffffff;
        uVar8 = 0xffffffff;
        if (0xffffff7f < uVar10 - 0x407f) {
          if (uVar10 < 0x406f) {
            local_108[0x22] = local_108[0xe];
            local_108[0x27] = 0;
            local_108[0x26] = 0;
            local_108[0x25] = 0;
            local_108[0x24] = 0;
            uVar7 = 0x6f - (uVar9 >> 0x10);
            local_108[0x23] = uVar9 & 0xffff | 0x10000;
            uVar5 = uVar7 >> 3 & 0xc;
            uVar10 = uVar7 & 0x1f ^ 0x1f;
            uVar9 = *(uint *)((int)local_108 + uVar5 + 0x88);
            uVar1 = *(uint *)((int)local_108 + uVar5 + 0x84);
            uVar8 = uVar9 >> (uVar7 & 0x1f) |
                    (*(int *)((int)local_108 + uVar5 + 0x8c) << 1) << uVar10;
            uVar11 = uVar1 >> (uVar7 & 0x1f) | (uVar9 << 1) << uVar10;
            uVar5 = *(uint *)((int)local_108 + uVar5 + 0x80) >> (uVar7 & 0x1f) |
                    (uVar1 << 1) << uVar10;
          }
          else {
            local_108[0x2e] = local_108[0xe];
            uVar11 = (uVar9 >> 0x10) + 0x11;
            local_108[0x2f] = uVar9 & 0xffff;
            local_108[0x2b] = 0;
            local_108[0x2a] = 0;
            local_108[0x29] = 0;
            local_108[0x28] = 0;
            uVar7 = uVar11 & 0x1f ^ 0x1f;
            iVar3 = -(uVar11 >> 3 & 0xc);
            uVar10 = *(uint *)((int)local_108 + iVar3 + 0xb4);
            uVar9 = *(uint *)((int)local_108 + iVar3 + 0xb0);
            uVar8 = *(int *)((int)local_108 + iVar3 + 0xb8) << (uVar11 & 0x1f) |
                    (uVar10 >> 1) >> uVar7;
            uVar5 = uVar9 << (uVar11 & 0x1f);
            uVar11 = uVar10 << (uVar11 & 0x1f) | (uVar9 >> 1) >> uVar7;
          }
        }
      }
    }
    *(uint *)(r + 8) = uVar8;
    *(uint *)(r + 4) = uVar11;
    *(uint *)r = uVar5;
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[2] low_to_high@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: u128 result@[???] */
    uVar5 = 0;
    if ((int)uVar9 < 0) {
      uVar11 = 0;
      uVar8 = 0;
      uVar10 = 0;
    }
    else {
      uVar7 = (uVar9 & 0x7fffffff) >> 0x10;
      uVar11 = 0;
      uVar8 = 0;
      uVar10 = 0;
      if (0x3ffe < uVar7) {
        uVar5 = 0xffffffff;
        uVar11 = 0xffffffff;
        uVar8 = 0xffffffff;
        uVar10 = 0xffffffff;
        if (0xffffff7f < uVar7 - 0x407f) {
          local_108[0x3f] = uVar9 & 0xffff | 0x10000;
          if (uVar7 < 0x406f) {
            local_108[0x32] = local_108[0xe];
            local_108[0x33] = local_108[0x3f];
            local_108[0x37] = 0;
            local_108[0x36] = 0;
            local_108[0x35] = 0;
            local_108[0x34] = 0;
            uVar5 = 0x6f - (uVar9 >> 0x10);
            uVar9 = uVar5 >> 3 & 0xc;
            uVar7 = uVar5 & 0x1f ^ 0x1f;
            uVar8 = *(uint *)((int)local_108 + uVar9 + 0xcc);
            uVar11 = *(uint *)((int)local_108 + uVar9 + 200);
            uVar1 = *(uint *)((int)local_108 + uVar9 + 0xc4);
            uVar10 = uVar8 >> (uVar5 & 0x1f);
            uVar8 = uVar11 >> (uVar5 & 0x1f) | (uVar8 << 1) << uVar7;
            uVar11 = uVar1 >> (uVar5 & 0x1f) | (uVar11 << 1) << uVar7;
            uVar5 = *(uint *)((int)local_108 + uVar9 + 0xc0) >> (uVar5 & 0x1f) |
                    (uVar1 << 1) << uVar7;
          }
          else {
            local_108[0x3e] = local_108[0xe];
            uVar11 = (uVar9 >> 0x10) + 0x11;
            local_108[0x3b] = 0;
            local_108[0x3a] = 0;
            local_108[0x39] = 0;
            local_108[0x38] = 0;
            uVar1 = uVar11 & 0x1f ^ 0x1f;
            iVar3 = -(uVar11 >> 3 & 0xc);
            uVar5 = *(uint *)((int)local_108 + iVar3 + 0xf8);
            uVar7 = *(uint *)((int)local_108 + iVar3 + 0xf4);
            uVar9 = *(uint *)((int)local_108 + iVar3 + 0xf0);
            uVar10 = *(int *)((int)local_108 + iVar3 + 0xfc) << (uVar11 & 0x1f) |
                     (uVar5 >> 1) >> uVar1;
            uVar8 = uVar5 << (uVar11 & 0x1f) | (uVar7 >> 1) >> uVar1;
            uVar5 = uVar9 << (uVar11 & 0x1f);
            uVar11 = uVar7 << (uVar11 & 0x1f) | (uVar9 >> 1) >> uVar1;
          }
        }
      }
    }
    *(uint *)(r + 0xc) = uVar10;
    *(uint *)(r + 8) = uVar8;
    *(uint *)(r + 4) = uVar11;
    *(uint *)r = uVar5;
    break;
  default:
                    /* Unresolved local var: math.frexp.Frexp(f128) result@[???]
                       Unresolved local var: u15 e@[???] */
    uVar11 = uVar9 >> 0x10;
    uVar10 = 0;
    if ((uVar11 - 1 & 0x7fff) < 0x7ffe) {
      uVar1 = uVar11 & 0x7fff;
      uVar7 = 0x406f;
      if (0x406f < uVar1) {
        uVar7 = uVar1;
      }
      uVar7 = uVar7 + 0x7fffbf91 & 0x7fffffff;
      if (0x406f < uVar1) {
                    /* Unresolved local var: u128 mantissa_mask@[???]
                       Unresolved local var: i32 exponent@[???] */
        uVar9 = uVar9 & 0x8000ffff | 0x406f0000;
        uVar11 = uVar9 >> 0x10;
      }
    }
    else {
      uVar7 = 0;
    }
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u128 result@[???] */
    if ((int)uVar9 < 0) {
      uVar12 = 0;
      uVar1 = 0;
      uVar13 = 0;
    }
    else {
      uVar14 = uVar11 & 0x7fff;
      uVar12 = 0;
      uVar1 = 0;
      uVar13 = 0;
      if (0x3ffe < uVar14) {
        if (uVar14 - 0x407f < 0xffffff80) {
          uVar10 = 0xffffffff;
          uVar12 = 0xffffffff;
          uVar1 = 0xffffffff;
          uVar13 = 0x1ffff;
        }
        else {
          local_108[0xf] = uVar9 & 0xffff | 0x10000;
          if (uVar14 < 0x406f) {
            local_108[2] = local_108[0xe];
            local_108[3] = local_108[0xf];
            local_108[7] = 0;
            local_108[6] = 0;
            local_108[5] = 0;
            local_108[4] = 0;
            uVar11 = 0x6f - uVar11;
            uVar9 = uVar11 >> 3 & 0xc;
            uVar10 = uVar11 & 0x1f ^ 0x1f;
            uVar1 = *(uint *)((int)local_108 + uVar9 + 0xc);
            uVar12 = *(uint *)((int)local_108 + uVar9 + 8);
            uVar14 = *(uint *)((int)local_108 + uVar9 + 4);
            uVar13 = uVar1 >> (uVar11 & 0x1f);
            uVar1 = uVar12 >> (uVar11 & 0x1f) | (uVar1 << 1) << uVar10;
            uVar12 = uVar14 >> (uVar11 & 0x1f) | (uVar12 << 1) << uVar10;
            uVar10 = *(uint *)((int)local_108 + uVar9) >> (uVar11 & 0x1f) | (uVar14 << 1) << uVar10;
          }
          else {
            uVar11 = uVar11 + 0x11;
            local_108[0xb] = 0;
            local_108[10] = 0;
            local_108[9] = 0;
            local_108[8] = 0;
            uVar14 = uVar11 & 0x1f ^ 0x1f;
            iVar3 = -(uVar11 >> 3 & 0xc);
            uVar10 = *(uint *)((int)local_108 + iVar3 + 0x38);
            uVar12 = *(uint *)((int)local_108 + iVar3 + 0x34);
            uVar9 = *(uint *)((int)local_108 + iVar3 + 0x30);
            uVar13 = *(int *)((int)local_108 + iVar3 + 0x3c) << (uVar11 & 0x1f) |
                     (uVar10 >> 1) >> uVar14;
            uVar1 = uVar10 << (uVar11 & 0x1f) | (uVar12 >> 1) >> uVar14;
            uVar10 = uVar9 << (uVar11 & 0x1f);
            uVar12 = uVar12 << (uVar11 & 0x1f) | (uVar9 >> 1) >> uVar14;
          }
        }
      }
    }
    if ((uVar8 & 0xffff) == 0) {
      r = (u8 *)0x1;
    }
    else {
      puVar2 = r;
      do {
        puVar2[0] = 0;
        puVar2[1] = 0;
        puVar2[2] = 0;
        puVar2[3] = 0;
        uVar5 = uVar5 - 4;
        puVar2 = puVar2 + 4;
      } while (uVar5 != 0);
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u8 head@[???] */
    uVar8 = uVar7 & 7;
    uVar5 = (uVar13 & 0x1ffff) << uVar8;
    uVar11 = uVar1 << uVar8 | (uVar12 >> 1) >> (~uVar8 & 0x1f);
    uVar12 = uVar12 << uVar8 | (uVar10 >> 1) >> (uVar8 ^ 0x1f);
    uVar9 = uVar5 | (uVar1 >> 1) >> (uVar8 ^ 0x1f);
    bVar6 = (byte)(uVar5 >> 0x10);
    pbVar4 = r + (uVar7 >> 3);
    iVar3 = uVar10 << uVar8;
    if (uVar8 != 7) {
                    /* Unresolved local var: u8 tail@[???] */
      bVar6 = pbVar4[0xe] & (byte)(-2 << uVar8) | bVar6;
    }
    pbVar4[0xe] = bVar6;
    pbVar4[4] = (byte)uVar12;
    pbVar4[3] = (byte)((uint)iVar3 >> 0x18);
    pbVar4[2] = (byte)((uint)iVar3 >> 0x10);
    pbVar4[1] = (byte)((uint)iVar3 >> 8);
    pbVar4[8] = (byte)uVar11;
    pbVar4[7] = (byte)(uVar12 >> 0x18);
    pbVar4[6] = (byte)(uVar12 >> 0x10);
    pbVar4[5] = (byte)(uVar12 >> 8);
    pbVar4[0xc] = (byte)uVar9;
    pbVar4[0xb] = (byte)(uVar11 >> 0x18);
    pbVar4[10] = (byte)(uVar11 >> 0x10);
    pbVar4[9] = (byte)(uVar11 >> 8);
    pbVar4[0xd] = (byte)(uVar9 >> 8);
    *pbVar4 = *pbVar4 & ~(byte)(-1 << uVar8) | (byte)iVar3;
  }
  return;
}

