
/* WARNING: Removing unreachable block (ram,0x0007ba70) */

void __fixunshfei(u8 *r,usize bits,u16 a)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  undefined4 uVar5;
  int iVar6;
  undefined6 in_register_00000028;
  uint uVar8;
  ulonglong uVar7;
  ulonglong uVar9;
  ushort uVar10;
  ulonglong uVar11;
  uint uVar12;
  longlong lVar13;
  int local_44 [8];
  int local_24 [9];
  
  uVar7 = CONCAT62(in_register_00000028,a);
  uVar4 = (uint)uVar7;
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar9 = 1;
  }
  else {
    uVar9 = (ulonglong)
            (uint)(1 << (0x20U - (int)LZCOUNT(((uint)(((ulonglong)bits + 7 & 0xffffffff) >> 3) &
                                              0x3fff) - 1 & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar9) {
      uVar9 = 8;
    }
  }
  uVar11 = (((ulonglong)(bits >> 3) & 0x1fff) - (ulonglong)((bits & 7) == 0)) + uVar9 & -uVar9;
  uVar9 = (uVar11 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f16) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: u11 int@[???] */
  if ((uint)uVar9 < 2) {
    if (uVar9 == 0) {
      return;
    }
    if (uVar9 == 1) {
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
      iVar6 = 0;
      if (((-1 < (short)a) && (uVar9 = (uVar7 & 0xffffffff) >> 10 & 0x1f, 0xe < uVar9)) &&
         (iVar6 = -1, uVar9 != 0x1f)) {
        uVar4 = a & 0x3ff | 0x400;
        iVar6 = (int)((uVar7 & 0xffffffff) >> 10);
        if (uVar9 < 0x19) {
          *(uint *)r = uVar4 >> (9U - iVar6 & 0xf);
          return;
        }
        iVar6 = uVar4 << (iVar6 + 7U & 0x1f);
      }
      *(int *)r = iVar6;
      return;
    }
  }
  else {
    if ((uint)uVar9 == 2) {
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u64 result@[???] */
      uVar4 = 0;
      if (((short)a < 0) || (uVar9 = (uVar7 & 0xffffffff) >> 10 & 0x1f, uVar9 < 0xf)) {
        uVar8 = 0;
      }
      else {
        uVar4 = 0xffffffff;
        uVar8 = 0xffffffff;
        if (uVar9 != 0x1f) {
          uVar4 = a & 0x3ff | 0x400;
          iVar6 = (int)((uVar7 & 0xffffffff) >> 10);
          if (uVar9 < 0x19) {
            uVar4 = uVar4 >> (9U - iVar6 & 0xf);
            uVar8 = 0;
          }
          else {
            uVar12 = iVar6 + 0x27U & 0x3f;
            uVar8 = uVar4 >> (0x20 - uVar12 & 0x3f) | uVar4 << (uVar12 - 0x20 & 0x3f);
            uVar4 = uVar4 << uVar12;
          }
        }
      }
      *(uint *)r = uVar8;
      *(uint *)(r + 4) = uVar4;
      return;
    }
    if (uVar9 == 3) {
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u128 result@[???] */
      uVar4 = 0;
      if ((-1 < (short)a) && (uVar9 = (uVar7 & 0xffffffff) >> 10 & 0x1f, 0xe < uVar9)) {
        uVar4 = 0xffffffff;
        uVar8 = 0xffffffff;
        uVar12 = 0xffffffff;
        if (uVar9 == 0x1f) goto LAB_0007ba94;
        uVar7 = (uVar7 & 0xffffffff) >> 10;
        if (0x18 < uVar9) {
          uVar7 = uVar7 + 0x67;
          uVar2 = (uint)(uVar7 >> 3) & 0xc;
          uVar4 = *(uint *)((int)local_44 + uVar2 + 8);
          uVar1 = (uint)uVar7 & 0x1f;
          uVar12 = *(uint *)((int)local_44 + uVar2 + 4);
          uVar8 = uVar12 << uVar1 | uVar4 >> (0x20 - uVar1 & 0x3f);
          uVar12 = *(int *)((int)local_44 + uVar2) << uVar1 | uVar12 >> (0x20 - uVar1 & 0x3f);
          uVar4 = uVar4 << uVar1;
          goto LAB_0007ba94;
        }
        uVar4 = (a & 0x3ff | 0x400) >> (9U - (int)uVar7 & 0xf);
      }
      uVar8 = 0;
      uVar12 = 0;
LAB_0007ba94:
      *(uint *)r = uVar12;
      *(uint *)(r + 4) = uVar8;
      *(uint *)(r + 8) = uVar4;
      return;
    }
    if (uVar9 == 4) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[2] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u128 result@[???] */
      uVar4 = 0;
      if ((-1 < (short)a) && (uVar9 = (uVar7 & 0xffffffff) >> 10 & 0x1f, 0xe < uVar9)) {
        uVar4 = 0xffffffff;
        uVar8 = 0xffffffff;
        uVar12 = 0xffffffff;
        uVar5 = 0xffffffff;
        if (uVar9 == 0x1f) goto LAB_0007bab8;
        uVar7 = (uVar7 & 0xffffffff) >> 10;
        if (0x18 < uVar9) {
          uVar7 = uVar7 + 0x67;
          uVar2 = (uint)(uVar7 >> 3) & 0xc;
          uVar5 = 0;
          uVar1 = (uint)uVar7 & 0x1f;
          uVar4 = *(uint *)((int)local_24 + uVar2 + 8);
          uVar12 = *(uint *)((int)local_24 + uVar2 + 4);
          uVar8 = uVar12 << uVar1 | uVar4 >> (0x20 - uVar1 & 0x3f);
          uVar12 = *(int *)((int)local_24 + uVar2) << uVar1 | uVar12 >> (0x20 - uVar1 & 0x3f);
          uVar4 = uVar4 << uVar1;
          goto LAB_0007bab8;
        }
        uVar4 = (a & 0x3ff | 0x400) >> (9U - (int)uVar7 & 0xf);
      }
      uVar12 = 0;
      uVar8 = 0;
      uVar5 = 0;
LAB_0007bab8:
      *(undefined4 *)r = uVar5;
      *(uint *)(r + 4) = uVar12;
      *(uint *)(r + 8) = uVar8;
      *(uint *)(r + 0xc) = uVar4;
      return;
    }
  }
                    /* Unresolved local var: math.frexp.Frexp(f16) result@[???]
                       Unresolved local var: u16 v@[???]
                       Unresolved local var: u10 m@[???]
                       Unresolved local var: u5 e@[???] */
  uVar9 = (uVar7 & 0xffffffff) >> 10;
  iVar6 = (int)uVar9;
  uVar8 = 0;
  if (((uVar9 - 1 & 0x1f) < 0x1e) && (uVar7 = (uVar7 & 0xffffffff) >> 10 & 0x1f, 0x19 < uVar7)) {
    uVar7 = uVar7 - 0x80000019;
                    /* Unresolved local var: u16 repr@[DW_OP_breg5(r5): 0; DW_OP_constu: 14336;
                       DW_OP_or; DW_OP_stack_value]
                       Unresolved local var: u16 mantissa_mask@[???]
                       Unresolved local var: i32 exponent@[???] */
    uVar9 = (ulonglong)a & 0x83ff | 0x6400;
    uVar4 = (uint)uVar9;
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: u32 result@[???] */
    iVar6 = (int)(uVar9 >> 10);
    uVar9 = 0x19;
  }
  else {
    uVar9 = uVar9 & 0x1f;
    uVar7 = 0;
    if (uVar9 < 0xf) goto LAB_0007bc5c;
  }
  if ((-1 < (short)uVar4) && (uVar8 = 0xffffffff, uVar9 != 0x1f)) {
    uVar8 = uVar4 & 0x3ff | 0x400;
    if (uVar9 < 0x19) {
      uVar8 = uVar8 >> (9U - iVar6 & 0xf);
    }
    else {
      uVar8 = uVar8 << (iVar6 + 7U & 0x1f);
    }
  }
LAB_0007bc5c:
  uVar11 = uVar11 & 0xffff;
  if (uVar11 == 0) {
    r = (u8 *)0x1;
  }
  else {
    lVar13 = ZEXT48(r) - 4;
    do {
      *(undefined4 *)(lVar13 + 4) = 0;
      uVar9 = lVar13 + 8;
      lVar13 = lVar13 + 4;
    } while ((uVar9 & 0xffffffff) != (ZEXT48(r) + uVar11 & 0xffffffff));
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: u8 head@[???]
                       Unresolved local var: u16 write_value@[???] */
  iVar3 = (int)uVar11;
  uVar4 = (uint)uVar7;
  iVar6 = iVar3 - (int)((uVar7 & 6) + 0x12 >> 3);
  uVar10 = (ushort)((uVar8 & 0x7ff) << (uVar4 & 0xf)) |
           (ushort)r[iVar3 + -1] & ~(ushort)(-1 << (uVar4 & 0x3f));
  if (5 < (uVar7 & 7)) {
                    /* Unresolved local var: u4 tail_len@[???] */
    uVar4 = uVar4 + 3 & 7;
    r[iVar6] = r[iVar6] & (byte)(-1 << uVar4) | (byte)((uVar8 & 0x7ff) >> (0xb - uVar4 & 0x3f));
    *(ushort *)(r + iVar3 + -2) = uVar10;
    return;
  }
  if ((uVar7 & 7) == 5) {
    *(ushort *)(r + iVar3 + -2) = uVar10;
    return;
  }
                    /* Unresolved local var: u8 tail@[???] */
  *(ushort *)(r + iVar3 + -2) =
       (ushort)(((ulonglong)r[iVar6] & (ulonglong)(uint)(-2 << (uVar4 + 2 & 7))) << 8) | uVar10;
  return;
}

