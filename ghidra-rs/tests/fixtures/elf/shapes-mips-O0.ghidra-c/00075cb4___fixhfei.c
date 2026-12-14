
void __fixhfei(u8 *r,usize bits,u16 a)

{
  bool bVar1;
  uint extraout_v0;
  int iVar2;
  uint uVar3;
  uint uVar4;
  byte bVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  u8 *puVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  f16 in_f12;
  uint local_48 [12];
  
                    /* Unresolved local var: u16 byte_size@[???]
                       Unresolved local var: u16 previous_aligned@[???] */
  uVar8 = (uint)a;
  if (bits == 0) {
    uVar12 = 1;
  }
  else {
    uVar9 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar12 = 8;
    if (uVar9 < 8) {
      uVar12 = uVar9;
    }
  }
  uVar12 = (((bits & 0xfff8) >> 3) + (uint)((bits & 7) != 0) + uVar12) - 1 & -uVar12 & 0xffff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f16) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: i12 int@[???] */
  switch(uVar12 >> 2) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: i32 result@[???] */
    uVar8 = (a & 0x7fff) >> 10;
    uVar12 = 0;
    if (0xe < uVar8) {
      if (uVar8 == 0x1f) {
        *(uint *)r = (int)(short)a >> 0xf ^ 0x7fffffff;
        return;
      }
      uVar9 = a & 0x3ff | 0x400;
      if (uVar8 < 0x19) {
        uVar9 = uVar9 >> (9 - (a >> 10) & 0xf);
      }
      else {
        uVar9 = uVar9 << ((a >> 10) + 7 & 0x1f);
      }
      uVar12 = -uVar9;
      if (-1 < (short)a) {
        uVar12 = uVar9;
      }
    }
    *(uint *)r = uVar12;
    break;
  case 2:
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: i64 result@[???] */
    uVar8 = (a & 0x7fff) >> 10;
    uVar12 = 0;
    uVar9 = 0;
    if (0xe < uVar8) {
      if (uVar8 == 0x1f) {
        uVar12 = ~((int)(short)a >> 0xf);
        uVar9 = (int)(short)a >> 0xf ^ 0x7fffffff;
      }
      else {
        uVar12 = a & 0x3ff | 0x400;
        if (uVar8 < 0x19) {
          uVar9 = uVar12 >> (9 - (a >> 10) & 0xf);
          uVar13 = 0;
        }
        else {
          uVar8 = uVar8 + 0x27;
          uVar3 = uVar12 << (uVar8 & 0x1f);
          uVar9 = uVar3;
          uVar13 = (uVar12 >> 1) >> ((uVar8 & 0x3f ^ 0x1f) & 0x1f);
          if ((uVar8 & 0x20) != 0) {
            uVar9 = 0;
            uVar13 = uVar3;
          }
        }
        uVar12 = -uVar9;
        if (-1 < (short)a) {
          uVar12 = uVar9;
        }
        uVar9 = -(uVar13 + (uVar9 != 0));
        if (-1 < (short)a) {
          uVar9 = uVar13;
        }
      }
    }
    *(uint *)(r + 4) = uVar9;
    *(uint *)r = uVar12;
    break;
  case 3:
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: i128 result@[???] */
    uVar8 = (a & 0x7fff) >> 10;
    uVar12 = 0;
    if (uVar8 < 0xf) {
      local_48[0] = 0;
      uVar13 = 0;
    }
    else if (uVar8 == 0x1f) {
      uVar12 = ~((int)(short)a >> 0xf);
      local_48[0] = uVar12;
      uVar13 = uVar12;
    }
    else {
      local_48[0] = a & 0x3ff | 0x400;
      if (uVar8 < 0x19) {
        uVar9 = 0;
        local_48[0] = local_48[0] >> (9 - (a >> 10) & 0xf);
        uVar8 = 0;
      }
      else {
        uVar8 = uVar8 + 0x67;
        local_48[3] = 0;
        local_48[2] = 0;
        local_48[1] = 0;
        uVar3 = uVar8 & 0x1f ^ 0x1f;
        iVar2 = -((uVar8 & 0x60) >> 3);
        uVar13 = *(uint *)((int)local_48 + iVar2 + 4);
        uVar9 = *(int *)((int)local_48 + iVar2 + 8) << (uVar8 & 0x1f) | (uVar13 >> 1) >> uVar3;
        local_48[0] = *(uint *)((int)local_48 + iVar2) << (uVar8 & 0x1f);
        uVar8 = uVar13 << (uVar8 & 0x1f) | (*(uint *)((int)local_48 + iVar2) >> 1) >> uVar3;
      }
      uVar13 = 0;
      if ((short)a < 0) {
        bVar1 = local_48[0] != 0;
        local_48[0] = -local_48[0];
        uVar12 = (uint)(uVar8 != 0);
        if (uVar8 == 0) {
          uVar12 = (uint)bVar1;
        }
        uVar13 = -(uVar9 + uVar12);
        uVar12 = -(uVar8 + bVar1);
      }
    }
    *(uint *)(r + 8) = uVar13;
    *(uint *)(r + 4) = uVar12;
    *(uint *)r = local_48[0];
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[2] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: i128 result@[???] */
    uVar8 = (a & 0x7fff) >> 10;
    uVar12 = 0;
    if (uVar8 < 0xf) {
      uVar9 = 0;
      local_48[8] = 0;
      uVar13 = 0;
    }
    else if (uVar8 == 0x1f) {
      uVar12 = ~((int)(short)a >> 0xf);
      uVar9 = (int)(short)a >> 0xf ^ 0x7fffffff;
      local_48[8] = uVar12;
      uVar13 = uVar12;
    }
    else {
      local_48[8] = a & 0x3ff | 0x400;
      if (uVar8 < 0x19) {
        uVar7 = 0;
        uVar3 = 0;
        local_48[8] = local_48[8] >> (9 - (a >> 10) & 0xf);
        uVar8 = 0;
      }
      else {
        uVar8 = uVar8 + 0x67;
        local_48[0xb] = 0;
        local_48[10] = 0;
        local_48[9] = 0;
        local_48[7] = 0;
        local_48[6] = 0;
        local_48[5] = 0;
        local_48[4] = 0;
        uVar11 = uVar8 & 0x1f ^ 0x1f;
        iVar2 = -((uVar8 & 0x60) >> 3);
        uVar13 = *(uint *)((int)local_48 + iVar2 + 0x24);
        uVar3 = *(uint *)((int)local_48 + iVar2 + 0x28);
        uVar9 = *(uint *)((int)local_48 + iVar2 + 0x20);
        local_48[8] = uVar9 << (uVar8 & 0x1f);
        uVar7 = uVar3 << (uVar8 & 0x1f) | (uVar13 >> 1) >> uVar11;
        uVar3 = *(int *)((int)local_48 + iVar2 + 0x2c) << (uVar8 & 0x1f) | (uVar3 >> 1) >> uVar11;
        uVar8 = uVar13 << (uVar8 & 0x1f) | (uVar9 >> 1) >> uVar11;
      }
      uVar13 = 0;
      uVar9 = 0;
      if ((short)a < 0) {
        bVar1 = local_48[8] != 0;
        local_48[8] = -local_48[8];
        uVar12 = (uint)(uVar8 != 0);
        if (uVar8 == 0) {
          uVar12 = (uint)bVar1;
        }
        uVar13 = -uVar7 - uVar12;
        uVar9 = -(uVar3 + (uVar7 != 0) + (uint)(-uVar7 < uVar12));
        uVar12 = -(uVar8 + bVar1);
      }
    }
    *(uint *)(r + 0xc) = uVar9;
    *(uint *)(r + 8) = uVar13;
    *(uint *)(r + 4) = uVar12;
    *(uint *)r = local_48[8];
    break;
  default:
                    /* Unresolved local var: math.frexp.Frexp(f16) result@[???]
                       Unresolved local var: u16 v@[???]
                       Unresolved local var: u10 m@[???]
                       Unresolved local var: u5 e@[???] */
    uVar9 = (a & 0x7fff) >> 10;
    iVar2 = 0;
    if (uVar9 != 0x1f) {
      if (uVar9 == 0) {
        if ((a & 0x3ff) != 0) {
                    /* Unresolved local var: u4 offset@[???]
                       Unresolved local var: u4 shift@[???] */
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u4 abs_shift_amt@[???] */
          iVar2 = -0xe - LZCOUNT(uVar8 << 0x16);
        }
      }
      else {
        iVar2 = ((a & 0x7c00) >> 10) - 0xe;
      }
    }
    iVar6 = (iVar2 == uVar12 << 3) + 0xb;
    uVar13 = iVar2 - iVar6;
    uVar9 = uVar8;
    if (0 < (int)uVar13) {
      ldexp__func_87(in_f12,iVar6);
      uVar9 = extraout_v0 & 0xfc00;
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: i32 result@[???] */
      uVar8 = extraout_v0;
    }
    uVar9 = uVar9 >> 10;
    uVar7 = uVar9 & 0x1f;
    uVar3 = uVar13;
    if ((int)uVar13 < 1) {
      uVar3 = 0;
    }
    uVar11 = 0;
    if (0xe < uVar7) {
      if (uVar7 == 0x1f) {
        uVar11 = (int)(short)uVar8 >> 0xf ^ 0xffff;
      }
      else {
        uVar4 = uVar8 & 0x3ff | 0x400;
        if (uVar7 < 0x19) {
          uVar4 = uVar4 >> (9 - uVar9 & 0xf);
        }
        else {
          uVar4 = uVar4 << (uVar9 + 7 & 0x1f);
        }
        uVar11 = -uVar4;
        if (-1 < (short)uVar8) {
          uVar11 = uVar4;
        }
      }
    }
                    /* Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: u32 sign_bits@[???] */
    iVar2 = (int)(uVar11 << 0x14) >> 0x1f;
    *(int *)r = iVar2 << (uVar3 & 0x1f);
    if (uVar12 != 4) {
      iVar6 = uVar12 - 4;
      puVar10 = r;
      do {
        puVar10 = puVar10 + 4;
        *(int *)puVar10 = iVar2;
        iVar6 = iVar6 + -4;
      } while (iVar6 != 0);
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u8 head@[???] */
    if (uVar12 == 0) {
      r = (byte *)0x1;
    }
    iVar2 = (uVar11 & 0xfff) << (uVar3 & 0x1f);
    bVar5 = (byte)((uint)iVar2 >> 8);
    if ((int)uVar13 < 5) {
      if (-1 < (int)(uVar3 << 0x1d) >> 0x1d) {
                    /* Unresolved local var: u8 tail@[???] */
        bVar5 = r[1] & (byte)(-2 << (uVar3 + 3 & 7)) | bVar5;
      }
    }
    else {
                    /* Unresolved local var: u4 tail_len@[???] */
      r[2] = r[2] & (byte)(-1 << (uVar3 & 3)) |
             (byte)((uVar11 & 0xfff) >> (0xc - (uVar3 & 3) & 0x1f));
    }
    r[1] = bVar5;
    *r = (byte)iVar2 | ~(byte)(-1 << (uVar3 & 0x1f)) & *r;
  }
  return;
}

