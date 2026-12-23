
void __fixdfei(u8 *r,usize bits,f64 a)

{
  bool bVar1;
  byte bVar2;
  int iVar3;
  int iVar4;
  byte *pbVar5;
  int iVar6;
  ulonglong uVar7;
  i128 *piVar8;
  undefined4 uVar9;
  undefined4 uVar12;
  ulonglong uVar10;
  ulonglong uVar11;
  u8 *puVar13;
  undefined4 uVar16;
  longlong lVar14;
  ulonglong uVar15;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  longlong lVar20;
  ulonglong uVar21;
  f64 in_f1;
  i64 iVar22;
  f64 in_stack_ffffffc8;
  uint local_28;
  uint uStack_24;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar7 = 1;
  }
  else {
    uVar7 = (ulonglong)
            (uint)(1 << (0x20U - (int)LZCOUNT(((uint)(((ulonglong)bits + 7 & 0xffffffff) >> 3) &
                                              0x3fff) - 1 & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar7) {
      uVar7 = 8;
    }
  }
  uVar10 = (ulonglong)(bits >> 3) & 0x1fff;
  uVar12 = (undefined4)uVar10;
  lVar14 = ((ulonglong)bits & 7) - 1;
  uVar16 = (undefined4)lVar14;
  uVar10 = (uVar10 + (((ulonglong)bits & 7) - (lVar14 + (ulonglong)((bits & 7) == 0))) + uVar7) - 1;
  uVar9 = (undefined4)uVar10;
  uVar10 = uVar10 & -uVar7;
  uVar7 = (uVar10 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f64) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: i54 int@[???] */
  if ((uint)uVar7 < 2) {
    if (uVar7 == 0) {
      return;
    }
    if (uVar7 == 1) {
      *(int *)r = (int)(double)in_f1;
      return;
    }
  }
  else {
    if (uVar7 == 4) {
      piVar8 = __fixdfti(in_f1);
      *(i128 **)r = piVar8;
      *(undefined4 *)(r + 4) = uVar9;
      *(undefined4 *)(r + 8) = uVar12;
      *(undefined4 *)(r + 0xc) = uVar16;
      return;
    }
    if (uVar7 == 3) {
      __fixdfti(in_f1);
      *(undefined4 *)r = uVar9;
      *(undefined4 *)(r + 4) = uVar12;
      *(undefined4 *)(r + 8) = uVar16;
      return;
    }
    if (uVar7 == 2) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
      iVar22 = __fixdfdi(in_f1);
      *(int *)(r + 4) = (int)iVar22;
      *(int *)r = (int)((ulonglong)iVar22 >> 0x20);
      return;
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???] */
    }
  }
                    /* Unresolved local var: math.frexp.Frexp(f64) result@[???]
                       Unresolved local var: u64 v@[???]
                       Unresolved local var: u52 m@[???]
                       Unresolved local var: u11 e@[???] */
  local_28 = (uint)((ulonglong)in_f1 >> 0x20);
  uStack_24 = SUB84(in_f1,0);
  uVar17 = local_28 >> 0x14 & 0x7ff;
  if (uVar17 == 0x7ff) {
LAB_0007d1f0:
    uVar15 = 0;
LAB_0007d210:
    lVar14 = 0x36;
    uVar17 = uStack_24;
    if ((uVar15 & 0xffffffff) == (uVar10 & 0xffff) << 3) goto LAB_0007d228;
  }
  else {
    if (uVar17 != 0) {
      uVar17 = local_28 >> 0x14;
      local_28 = local_28 & 0x800fffff | 0x3fe00000;
      uVar15 = ((ulonglong)uVar17 & 0x7ff) - 0x3fe;
      goto LAB_0007d210;
    }
    if (((ulonglong)in_f1 & 0xffffffff) == 0 && ((ulonglong)in_f1 & 0xfffff00000000) == 0)
    goto LAB_0007d1f0;
                    /* Unresolved local var: u6 offset@[???]
                       Unresolved local var: u6 shift@[???] */
    uVar17 = local_28 << 0xc | uStack_24 >> 0x14;
    if (uVar17 == 0) {
      uVar15 = LZCOUNT(uStack_24 << 0xc) + 0x20;
    }
    else {
      uVar15 = LZCOUNT(uVar17);
    }
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[???] */
    uVar19 = (int)uVar15 + 1U & 0x3f;
    bVar1 = (uVar15 & 0x3f) < 0x33;
    uVar18 = 0;
    if (bVar1) {
      uVar17 = uStack_24 << uVar19;
    }
    else {
      uVar17 = 0;
    }
    if (bVar1) {
      uVar18 = (local_28 << uVar19 | uStack_24 >> (0x20 - uVar19 & 0x3f) |
               uStack_24 << (uVar19 - 0x20 & 0x3f)) & 0xfffff;
    }
    local_28 = uVar18 | local_28 & 0x80000000 | 0x3fe00000;
    uVar15 = -uVar15 - 0x3fe;
    lVar14 = 0x36;
    uStack_24 = uVar17;
    if ((uVar15 & 0xffffffff) == (uVar10 & 0xffff) << 3) goto LAB_0007d228;
  }
  lVar14 = 0x35;
  uVar17 = uStack_24;
LAB_0007d228:
  uVar15 = uVar15 - lVar14;
  uVar21 = uVar15 & ~(longlong)((int)uVar15 >> 0x1f);
  if (0 < (longlong)uVar15) {
    in_f1 = (f64)CONCAT44(local_28,uVar17);
    ldexp__func_29(in_stack_ffffffc8,(i32)lVar14);
  }
  iVar22 = __fixdfdi(in_f1);
                    /* Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: u32 sign_bits@[???] */
  uVar15 = (uVar21 & 0xffffffff) >> 5;
  uVar7 = uVar7 + ~uVar15;
  uVar17 = (uint)((ulonglong)iVar22 >> 0x20);
  iVar3 = (int)uVar17 >> 0x15;
  uVar11 = (uVar21 & 0xffffffff) >> 3 & 0x1ffffffc;
  if (uVar7 != 0) {
    lVar14 = ZEXT48(r) - 4;
    lVar20 = ((((uVar10 & 0xfffc) - uVar11) - 8 & 0xffffffff) >> 2) + 1;
    do {
      lVar14 = lVar14 + 4;
      *(int *)lVar14 = iVar3;
      lVar20 = lVar20 + -1;
    } while (lVar20 != 0);
  }
  uVar18 = (uint)uVar21;
  *(int *)(r + (int)((uVar7 & 0xffffffff) << 2)) = iVar3 << (uVar18 & 0x1f);
  if (uVar15 != 0) {
    lVar14 = ((uVar10 & 0xfffc) - uVar11) + ZEXT48(r) + -4;
    lVar20 = ((uVar11 - 4 & 0xffffffff) >> 2) + 1;
    do {
      lVar14 = lVar14 + 4;
      *(undefined4 *)lVar14 = 0;
      lVar20 = lVar20 + -1;
    } while (lVar20 != 0);
  }
  puVar13 = (u8 *)0x1;
  if ((uVar10 & 0xffff) != 0) {
    puVar13 = r;
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[DW_OP_reg26(r26)]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u56 write_value@[???]
                       Unresolved local var: u8 head@[???] */
  uVar7 = uVar21 & 7;
  uVar17 = uVar17 & 0x3fffff;
  iVar6 = (int)(uVar7 + 0x3d >> 3);
  pbVar5 = puVar13 + ((int)(uVar10 & 0xffff) - ((int)((uVar21 & 0xffffffff) >> 3) + iVar6));
  bVar2 = pbVar5[iVar6 + -1];
  iVar4 = (int)uVar7;
  uVar19 = uVar17 << iVar4 | (uint)iVar22 >> (0x20U - iVar4 & 0x3f);
  iVar3 = (uint)iVar22 << iVar4;
  if (uVar7 < 3) {
    if (uVar7 != 2) {
                    /* Unresolved local var: u8 tail@[???] */
      uVar19 = ((uint)*pbVar5 & -2 << (uVar18 + 5 & 7)) << 0x10 | uVar19;
    }
  }
  else {
                    /* Unresolved local var: u6 tail_len@[???] */
    uVar18 = uVar18 + 6 & 7;
    *pbVar5 = *pbVar5 & (byte)(-1 << uVar18) | (byte)(uVar17 >> (0x36 - uVar18 & 0x1f));
  }
  pbVar5[iVar6 + -5] = (byte)uVar19;
  pbVar5[iVar6 + -6] = (byte)(uVar19 >> 8);
  pbVar5[iVar6 + -4] = (byte)((uint)iVar3 >> 0x18);
  pbVar5[iVar6 + -3] = (byte)((uint)iVar3 >> 0x10);
  pbVar5[iVar6 + -7] = (byte)(uVar19 >> 0x10);
  pbVar5[iVar6 + -2] = (byte)((uint)iVar3 >> 8);
  pbVar5[iVar6 + -1] = (byte)iVar3 | bVar2 & ~(byte)(-1 << iVar4);
  return;
}

