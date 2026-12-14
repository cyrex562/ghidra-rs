
void __fixunsxfei(u8 *r,usize bits,compiler_rt_f80__struct_2_Abi a)

{
  int iVar1;
  uint uVar2;
  u8 *puVar3;
  uint *puVar4;
  uint uVar5;
  byte bVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint local_e8 [56];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar5 = 1;
  }
  else {
    uVar11 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar5 = 8;
    if (uVar11 < 8) {
      uVar5 = uVar11;
    }
  }
  uVar11 = (uint)(short)a.exponent;
  uVar8 = (((bits & 0xfff8) >> 3) + (uint)((bits & 7) != 0) + uVar5) - 1 & -uVar5;
  uVar5 = uVar8 & 0xffff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f80) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: u64 int@[???] */
  switch(uVar5 >> 2) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i32 exponent@[DW_OP_breg9(t1): 0; DW_OP_constu: 65535;
                       DW_OP_and; DW_OP_constu: 16383; DW_OP_minus; DW_OP_stack_value]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: u32 result@[???] */
    uVar5 = 0;
    if (((-1 < (int)uVar11) && (0x3ffe < (uVar11 & 0x7fff))) &&
       (uVar5 = 0xffffffff, (uVar11 & 0x7fff) < 0x401f)) {
      local_e8[0xf] = 0;
      local_e8[0xe] = 0;
      local_e8[0xd] = 0;
      local_e8[0xc] = 0;
      local_e8[0xb] = 0;
      local_e8[10] = 0;
      uVar11 = 0x3e - uVar11;
      uVar5 = uVar11 >> 3 & 0xc;
      uVar5 = *(uint *)((int)local_e8 + uVar5 + 0x20) >> (uVar11 & 0x1f) |
              (*(int *)((int)local_e8 + uVar5 + 0x24) << 1) << (uVar11 & 0x1f ^ 0x1f);
    }
    *(uint *)r = uVar5;
    break;
  case 2:
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: u64 result@[???] */
    uVar5 = 0;
    if ((int)uVar11 < 0) {
      uVar8 = 0;
    }
    else {
      uVar11 = uVar11 & 0x7fff;
      uVar8 = 0;
      if (0x3ffe < uVar11) {
        uVar5 = 0xffffffff;
        uVar8 = 0xffffffff;
        if (uVar11 - 0x3fff < 0x40) {
          if (uVar11 - 0x3fff == 0x3f) {
            uVar5 = (uint)a.mantissa;
            uVar8 = a.mantissa._4_4_;
          }
          else {
            local_e8[0x17] = 0;
            local_e8[0x16] = 0;
            local_e8[0x15] = 0;
            local_e8[0x14] = 0;
            local_e8[0x13] = 0;
            local_e8[0x12] = 0;
            uVar11 = 0x3e - uVar11;
            uVar10 = uVar11 >> 3 & 0xc;
            uVar5 = *(uint *)((int)local_e8 + uVar10 + 0x44);
            uVar7 = uVar11 & 0x1f ^ 0x1f;
            uVar8 = uVar5 >> (uVar11 & 0x1f) |
                    (*(int *)((int)local_e8 + uVar10 + 0x48) << 1) << uVar7;
            uVar5 = *(uint *)((int)local_e8 + uVar10 + 0x40) >> (uVar11 & 0x1f) |
                    (uVar5 << 1) << uVar7;
          }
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
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: u128 result@[???] */
    uVar5 = 0;
    if ((int)uVar11 < 0) {
      uVar10 = 0;
      uVar8 = 0;
    }
    else {
      uVar11 = uVar11 & 0x7fff;
      uVar10 = 0;
      uVar8 = 0;
      if (0x3ffe < uVar11) {
        uVar5 = 0xffffffff;
        uVar10 = 0xffffffff;
        uVar8 = 0xffffffff;
        if (uVar11 < 0x407f) {
          if (uVar11 < 0x403e) {
            local_e8[0x1f] = 0;
            local_e8[0x1e] = 0;
            local_e8[0x1d] = 0;
            local_e8[0x1c] = 0;
            local_e8[0x1b] = 0;
            local_e8[0x1a] = 0;
            uVar11 = 0x3e - uVar11;
            uVar7 = uVar11 >> 3 & 0xc;
            uVar5 = *(uint *)((int)local_e8 + uVar7 + 100);
            uVar2 = uVar11 & 0x1f ^ 0x1f;
            uVar8 = 0;
            uVar10 = uVar5 >> (uVar11 & 0x1f) |
                     (*(int *)((int)local_e8 + uVar7 + 0x68) << 1) << uVar2;
            uVar5 = *(uint *)((int)local_e8 + uVar7 + 0x60) >> (uVar11 & 0x1f) |
                    (uVar5 << 1) << uVar2;
          }
          else {
            uVar11 = uVar11 + 0x42;
            local_e8[0x27] = 0;
            local_e8[0x26] = 0;
            local_e8[0x23] = 0;
            local_e8[0x22] = 0;
            local_e8[0x21] = 0;
            local_e8[0x20] = 0;
            uVar2 = uVar11 & 0x1f ^ 0x1f;
            iVar1 = -(uVar11 >> 3 & 0xc);
            uVar7 = *(uint *)((int)local_e8 + iVar1 + 0x94);
            uVar10 = *(uint *)((int)local_e8 + iVar1 + 0x90);
            uVar8 = *(int *)((int)local_e8 + iVar1 + 0x98) << (uVar11 & 0x1f) |
                    (uVar7 >> 1) >> uVar2;
            uVar5 = uVar10 << (uVar11 & 0x1f);
            uVar10 = uVar7 << (uVar11 & 0x1f) | (uVar10 >> 1) >> uVar2;
          }
        }
      }
    }
    *(uint *)(r + 8) = uVar8;
    *(uint *)(r + 4) = uVar10;
    *(uint *)r = uVar5;
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[2] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: u128 result@[???] */
    uVar5 = 0;
    if ((int)uVar11 < 0) {
      uVar10 = 0;
      uVar8 = 0;
      uVar7 = 0;
    }
    else {
      uVar11 = uVar11 & 0x7fff;
      uVar10 = 0;
      uVar8 = 0;
      uVar7 = 0;
      if (0x3ffe < uVar11) {
        uVar5 = 0xffffffff;
        uVar10 = 0xffffffff;
        uVar8 = 0xffffffff;
        uVar7 = 0xffffffff;
        if (uVar11 < 0x407f) {
          if (uVar11 < 0x403e) {
            local_e8[0x2f] = 0;
            local_e8[0x2e] = 0;
            local_e8[0x2d] = 0;
            local_e8[0x2c] = 0;
            local_e8[0x2b] = 0;
            local_e8[0x2a] = 0;
            uVar7 = 0;
            uVar11 = 0x3e - uVar11;
            uVar2 = uVar11 >> 3 & 0xc;
            uVar5 = *(uint *)((int)local_e8 + uVar2 + 0xa4);
            uVar9 = uVar11 & 0x1f ^ 0x1f;
            uVar8 = 0;
            uVar10 = uVar5 >> (uVar11 & 0x1f) |
                     (*(int *)((int)local_e8 + uVar2 + 0xa8) << 1) << uVar9;
            uVar5 = *(uint *)((int)local_e8 + uVar2 + 0xa0) >> (uVar11 & 0x1f) |
                    (uVar5 << 1) << uVar9;
          }
          else {
            uVar11 = uVar11 + 0x42;
            local_e8[0x37] = 0;
            local_e8[0x36] = 0;
            local_e8[0x33] = 0;
            local_e8[0x32] = 0;
            local_e8[0x31] = 0;
            local_e8[0x30] = 0;
            uVar9 = uVar11 & 0x1f ^ 0x1f;
            iVar1 = -(uVar11 >> 3 & 0xc);
            uVar8 = *(uint *)((int)local_e8 + iVar1 + 0xd8);
            uVar2 = *(uint *)((int)local_e8 + iVar1 + 0xd4);
            uVar10 = *(uint *)((int)local_e8 + iVar1 + 0xd0);
            uVar5 = uVar10 << (uVar11 & 0x1f);
            uVar7 = *(int *)((int)local_e8 + iVar1 + 0xdc) << (uVar11 & 0x1f) |
                    (uVar8 >> 1) >> uVar9;
            uVar8 = uVar8 << (uVar11 & 0x1f) | (uVar2 >> 1) >> uVar9;
            uVar10 = uVar2 << (uVar11 & 0x1f) | (uVar10 >> 1) >> uVar9;
          }
        }
      }
    }
    *(uint *)(r + 0xc) = uVar7;
    *(uint *)(r + 8) = uVar8;
    *(uint *)(r + 4) = uVar10;
    *(uint *)r = uVar5;
    break;
  default:
                    /* Unresolved local var: math.frexp.Frexp(f80) result@[???]
                       Unresolved local var: u64 m@[???]
                       Unresolved local var: u15 e@[DW_OP_reg9(t1)] */
    if ((uVar11 - 1 & 0x7fff) < 0x7ffe) {
      uVar2 = uVar11 & 0x7fff;
      uVar10 = 0x403e;
      if (0x403e < uVar2) {
        uVar10 = uVar2;
      }
      uVar7 = uVar10 + 0x7fffbfc2;
      uVar10 = uVar10 - 0x3ffe;
      if (0x403e < uVar2) {
                    /* Unresolved local var: u80 mantissa_mask@[???]
                       Unresolved local var: i32 exponent@[???] */
        uVar11 = uVar11 & 0xffff8000 | 0x403e;
      }
    }
    else {
      uVar10 = 0;
      uVar7 = 0;
    }
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: u64 result@[???] */
    uVar2 = 0;
    if ((short)uVar11 < 0) {
      uVar9 = 0;
joined_r0x00071ae8:
      a.mantissa._0_4_ = uVar2;
      a.mantissa._4_4_ = uVar9;
      if ((uVar8 & 0xffff) == 0) goto LAB_00071d10;
LAB_00071af0:
      puVar3 = r;
      do {
        puVar3[0] = 0;
        puVar3[1] = 0;
        puVar3[2] = 0;
        puVar3[3] = 0;
        uVar5 = uVar5 - 4;
        puVar3 = puVar3 + 4;
      } while (uVar5 != 0);
    }
    else {
      uVar11 = uVar11 & 0x7fff;
      uVar9 = 0;
      if (uVar11 < 0x3fff) goto joined_r0x00071ae8;
      uVar9 = 0xffffffff;
      uVar2 = 0xffffffff;
      if (0x3f < uVar11 - 0x3fff) goto joined_r0x00071ae8;
      if (uVar11 - 0x3fff != 0x3f) {
        local_e8[7] = 0;
        local_e8[6] = 0;
        local_e8[5] = 0;
        local_e8[4] = 0;
        local_e8[3] = 0;
        local_e8[2] = 0;
        uVar11 = 0x3e - uVar11;
        uVar12 = uVar11 >> 3 & 0xc;
        uVar2 = *(uint *)((int)local_e8 + uVar12 + 4);
        uVar13 = uVar11 & 0x1f ^ 0x1f;
        uVar9 = uVar2 >> (uVar11 & 0x1f) | (*(int *)((int)local_e8 + uVar12 + 8) << 1) << uVar13;
        uVar2 = *(uint *)((int)local_e8 + uVar12) >> (uVar11 & 0x1f) | (uVar2 << 1) << uVar13;
        goto joined_r0x00071ae8;
      }
      if ((uVar8 & 0xffff) != 0) goto LAB_00071af0;
LAB_00071d10:
      r = (u8 *)0x1;
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u8 head@[???]
                       Unresolved local var: u64 write_value@[???] */
    uVar10 = uVar10 & 7;
    puVar4 = (uint *)(r + ((uVar7 & 0x7fffffff) >> 3));
    if (uVar10 != 0) {
                    /* Unresolved local var: u6 tail_len@[DW_OP_reg3(v1)] */
      uVar5 = -uVar10;
      bVar6 = (byte)((a.mantissa._4_4_ << 1) << ((uVar5 & 0x3f ^ 0x1f) & 0x1f)) |
              (byte)((uint)a.mantissa >> (uVar5 & 0x1f));
      if ((uVar5 & 0x20) != 0) {
        bVar6 = (byte)(a.mantissa._4_4_ >> (uVar5 & 0x1f));
      }
      *(byte *)(puVar4 + 2) = (byte)puVar4[2] & (byte)(-1 << uVar10) | bVar6;
    }
    puVar4[1] = a.mantissa._4_4_ << uVar10 | ((uint)a.mantissa >> 1) >> (uVar10 ^ 0x1f);
    *puVar4 = (uint)a.mantissa << uVar10 | (uint)(byte)*puVar4 & ~(-1 << uVar10);
  }
  return;
}

