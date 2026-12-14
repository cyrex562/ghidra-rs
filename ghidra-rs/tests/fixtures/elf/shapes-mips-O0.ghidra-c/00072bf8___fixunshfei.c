
void __fixunshfei(u8 *r,usize bits,u16 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  byte bVar4;
  uint uVar5;
  u8 *puVar6;
  int iVar7;
  undefined2 in_register_0000001a;
  uint uVar8;
  uint uVar9;
  undefined4 uVar10;
  uint uVar11;
  uint local_38 [12];
  
                    /* Unresolved local var: u16 byte_size@[???]
                       Unresolved local var: u16 previous_aligned@[???] */
  uVar8 = CONCAT22(in_register_0000001a,a);
  if (bits == 0) {
    uVar3 = 1;
  }
  else {
    uVar5 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar3 = 8;
    if (uVar5 < 8) {
      uVar3 = uVar5;
    }
  }
  uVar5 = (((bits & 0xfff8) >> 3) + (uint)((bits & 7) != 0) + uVar3) - 1 & -uVar3;
  uVar3 = uVar5 & 0xffff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f16) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: u11 int@[???] */
  switch(uVar3 >> 2) {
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
                       Unresolved local var: u32 result@[???] */
    iVar7 = 0;
    if (((-1 < (short)a) && (uVar3 = (a & 0x7fff) >> 10, 0xe < uVar3)) &&
       (iVar7 = -1, uVar3 != 0x1f)) {
      uVar5 = a & 0x3ff | 0x400;
      if (uVar3 < 0x19) {
        *(uint *)r = uVar5 >> (9 - (uVar8 >> 10) & 0xf);
        return;
      }
      iVar7 = uVar5 << ((uVar8 >> 10) + 7 & 0x1f);
    }
    *(int *)r = iVar7;
    break;
  case 2:
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u64 result@[???] */
    uVar3 = 0;
    if ((short)a < 0) {
      uVar5 = 0;
    }
    else {
      uVar9 = (a & 0x7fff) >> 10;
      if (uVar9 < 0xf) {
        uVar5 = 0;
      }
      else {
        uVar3 = 0xffffffff;
        uVar5 = 0xffffffff;
        if (uVar9 != 0x1f) {
          uVar5 = a & 0x3ff | 0x400;
          if (uVar9 < 0x19) {
            uVar3 = uVar5 >> (9 - (uVar8 >> 10) & 0xf);
            uVar5 = 0;
          }
          else {
            uVar8 = (uVar8 >> 10) + 0x27;
            uVar9 = uVar5 << (uVar8 & 0x1f);
            uVar3 = uVar9;
            uVar5 = (uVar5 >> 1) >> ((uVar8 & 0x3f ^ 0x1f) & 0x1f);
            if ((uVar8 & 0x20) != 0) {
              uVar3 = 0;
              uVar5 = uVar9;
            }
          }
        }
      }
    }
    *(uint *)(r + 4) = uVar5;
    *(uint *)r = uVar3;
    break;
  case 3:
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u128 result@[???] */
    local_38[0] = 0;
    if ((short)a < 0) {
      uVar3 = 0;
      uVar5 = 0;
    }
    else {
      uVar9 = (a & 0x7fff) >> 10;
      if (uVar9 < 0xf) {
        uVar3 = 0;
        uVar5 = 0;
      }
      else {
        local_38[0] = 0xffffffff;
        uVar3 = 0xffffffff;
        uVar5 = 0xffffffff;
        if (uVar9 != 0x1f) {
          local_38[0] = a & 0x3ff | 0x400;
          if (uVar9 < 0x19) {
            uVar5 = 0;
            uVar3 = 0;
            local_38[0] = local_38[0] >> (9 - (uVar8 >> 10) & 0xf);
          }
          else {
            uVar9 = (uVar8 >> 10) + 0x67;
            local_38[3] = 0;
            local_38[2] = 0;
            local_38[1] = 0;
            uVar3 = uVar9 & 0x1f ^ 0x1f;
            iVar7 = -(uVar9 >> 3 & 0xc);
            uVar8 = *(uint *)((int)local_38 + iVar7 + 4);
            uVar5 = *(int *)((int)local_38 + iVar7 + 8) << (uVar9 & 0x1f) | (uVar8 >> 1) >> uVar3;
            uVar3 = uVar8 << (uVar9 & 0x1f) | (*(uint *)((int)local_38 + iVar7) >> 1) >> uVar3;
            local_38[0] = *(uint *)((int)local_38 + iVar7) << (uVar9 & 0x1f);
          }
        }
      }
    }
    *(uint *)(r + 8) = uVar5;
    *(uint *)(r + 4) = uVar3;
    *(uint *)r = local_38[0];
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
                       Unresolved local var: u128 result@[???] */
    local_38[8] = 0;
    if ((short)a < 0) {
      uVar3 = 0;
      uVar5 = 0;
      uVar10 = 0;
    }
    else {
      uVar9 = (a & 0x7fff) >> 10;
      if (uVar9 < 0xf) {
        uVar3 = 0;
        uVar5 = 0;
        uVar10 = 0;
      }
      else {
        local_38[8] = 0xffffffff;
        uVar3 = 0xffffffff;
        uVar5 = 0xffffffff;
        uVar10 = 0xffffffff;
        if (uVar9 != 0x1f) {
          local_38[8] = a & 0x3ff | 0x400;
          if (uVar9 < 0x19) {
            uVar5 = 0;
            uVar10 = 0;
            uVar3 = 0;
            local_38[8] = local_38[8] >> (9 - (uVar8 >> 10) & 0xf);
          }
          else {
            uVar9 = (uVar8 >> 10) + 0x67;
            local_38[0xb] = 0;
            local_38[10] = 0;
            local_38[9] = 0;
            local_38[7] = 0;
            local_38[6] = 0;
            local_38[5] = 0;
            local_38[4] = 0;
            uVar10 = 0;
            uVar3 = uVar9 & 0x1f ^ 0x1f;
            iVar7 = -(uVar9 >> 3 & 0xc);
            uVar8 = *(uint *)((int)local_38 + iVar7 + 0x24);
            local_38[8] = *(uint *)((int)local_38 + iVar7 + 0x20);
            uVar5 = *(int *)((int)local_38 + iVar7 + 0x28) << (uVar9 & 0x1f) | (uVar8 >> 1) >> uVar3
            ;
            uVar3 = uVar8 << (uVar9 & 0x1f) | (local_38[8] >> 1) >> uVar3;
            local_38[8] = local_38[8] << (uVar9 & 0x1f);
          }
        }
      }
    }
    *(undefined4 *)(r + 0xc) = uVar10;
    *(uint *)(r + 8) = uVar5;
    *(uint *)(r + 4) = uVar3;
    *(uint *)r = local_38[8];
    break;
  default:
                    /* Unresolved local var: math.frexp.Frexp(f16) result@[???]
                       Unresolved local var: u16 v@[???]
                       Unresolved local var: u10 m@[DW_OP_breg6(a2): 0; DW_OP_stack_value]
                       Unresolved local var: u5 e@[???] */
    uVar11 = uVar8 >> 10;
    uVar9 = 0;
    if ((uVar11 - 1 & 0x1f) < 0x1e) {
      uVar1 = (a & 0x7c00) >> 10;
      uVar2 = 0x19;
      if (0x19 < uVar1) {
        uVar2 = uVar1;
      }
      uVar2 = uVar2 + 0xffe7;
      if (0x19 < uVar1) {
                    /* Unresolved local var: u16 repr@[DW_OP_breg1(at): 0; DW_OP_constu: 14336;
                       DW_OP_or; DW_OP_stack_value]
                       Unresolved local var: u16 mantissa_mask@[???]
                       Unresolved local var: i32 exponent@[???] */
        uVar8 = a & 0x83ff | 0x6400;
        uVar11 = uVar8 >> 10;
      }
    }
    else {
      uVar2 = 0;
    }
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u32 result@[???] */
    uVar1 = uVar11 & 0x1f;
    if (((0xe < uVar1) && (-1 < (short)uVar8)) && (uVar9 = 0xffffffff, uVar1 != 0x1f)) {
      uVar9 = uVar8 & 0x3ff | 0x400;
      if (uVar1 < 0x19) {
        uVar9 = uVar9 >> (9 - uVar11 & 0xf);
      }
      else {
        uVar9 = uVar9 << (uVar11 + 7 & 0x1f);
      }
    }
    if ((uVar5 & 0xffff) == 0) {
      r = (byte *)0x1;
    }
    else {
      puVar6 = r;
      do {
        puVar6[0] = 0;
        puVar6[1] = 0;
        puVar6[2] = 0;
        puVar6[3] = 0;
        uVar3 = uVar3 - 4;
        puVar6 = puVar6 + 4;
      } while (uVar3 != 0);
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u3 store_tail_bits@[???] */
    iVar7 = (uVar9 & 0x7ff) << (uVar2 & 0xf);
    bVar4 = (byte)((uint)iVar7 >> 8);
    if ((uVar2 & 7) < 6) {
      if ((uVar2 & 7) != 5) {
                    /* Unresolved local var: u8 tail@[???] */
        bVar4 = r[1] & (byte)(-2 << (uVar2 + 2 & 7)) | bVar4;
      }
    }
    else {
                    /* Unresolved local var: u4 tail_len@[???] */
      uVar8 = uVar2 + 3 & 7;
      r[2] = r[2] & (byte)(-1 << uVar8) | (byte)((uVar9 & 0x7ff) >> (0xb - uVar8 & 0x1f));
    }
    r[1] = bVar4;
    *r = (byte)iVar7 | ~(byte)(-1 << (uVar2 & 0x1f)) & *r;
  }
  return;
}

