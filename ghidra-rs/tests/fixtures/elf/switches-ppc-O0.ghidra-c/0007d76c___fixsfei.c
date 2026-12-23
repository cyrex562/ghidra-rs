
void __fixsfei(u8 *r,usize bits,f32 a)

{
  int iVar1;
  ulonglong uVar2;
  i128 *piVar3;
  uint uVar4;
  undefined4 uVar6;
  longlong lVar5;
  u8 *puVar7;
  float x;
  undefined4 uVar10;
  ulonglong uVar8;
  ulonglong uVar9;
  int iVar11;
  undefined4 uVar13;
  longlong lVar12;
  longlong lVar14;
  longlong lVar15;
  ulonglong uVar16;
  f32 a_00;
  double in_f1;
  i64 iVar17;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar2 = 1;
  }
  else {
    uVar2 = (ulonglong)
            (uint)(1 << (0x20U - (int)LZCOUNT(((uint)(((ulonglong)bits + 7 & 0xffffffff) >> 3) &
                                              0x3fff) - 1 & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar2) {
      uVar2 = 8;
    }
  }
  uVar8 = (ulonglong)(bits >> 3) & 0x1fff;
  uVar10 = (undefined4)uVar8;
  lVar12 = ((ulonglong)bits & 7) - 1;
  uVar13 = (undefined4)lVar12;
  uVar8 = (uVar8 + (((ulonglong)bits & 7) - (lVar12 + (ulonglong)((bits & 7) == 0))) + uVar2) - 1;
  uVar6 = (undefined4)uVar8;
  uVar8 = uVar8 & -uVar2;
  uVar2 = (uVar8 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f32) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: i25 int@[???] */
  if ((uint)uVar2 < 2) {
    if (uVar2 == 0) {
      return;
    }
    if (uVar2 == 1) {
      *(int *)r = (int)in_f1;
      return;
    }
  }
  else {
    a_00 = (f32)((ulonglong)in_f1 >> 0x20);
    if (uVar2 == 4) {
      piVar3 = __fixsfti(a_00);
      *(i128 **)r = piVar3;
      *(undefined4 *)(r + 4) = uVar6;
      *(undefined4 *)(r + 8) = uVar10;
      *(undefined4 *)(r + 0xc) = uVar13;
      return;
    }
    if (uVar2 == 3) {
      __fixsfti(a_00);
      *(undefined4 *)r = uVar6;
      *(undefined4 *)(r + 4) = uVar10;
      *(undefined4 *)(r + 8) = uVar13;
      return;
    }
    if (uVar2 == 2) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
      iVar17 = __fixsfdi(a_00);
      *(int *)(r + 4) = (int)iVar17;
      *(int *)r = (int)((ulonglong)iVar17 >> 0x20);
      return;
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???] */
    }
  }
                    /* Unresolved local var: math.frexp.Frexp(f32) result@[???]
                       Unresolved local var: u32 v@[???]
                       Unresolved local var: u23 m@[???]
                       Unresolved local var: u8 e@[???] */
  x = (float)in_f1;
  uVar9 = 0;
  uVar4 = (uint)x >> 0x17 & 0xff;
  if (uVar4 == 0xff) {
LAB_0007d8e8:
    lVar12 = 0x19;
    if ((uVar9 & 0xffffffff) == (uVar8 & 0xffff) << 3) goto LAB_0007d8fc;
  }
  else {
    if (uVar4 != 0) {
      uVar4 = (uint)x >> 0x17;
      x = (float)((uint)x & 0x807fffff | 0x3f000000);
      uVar9 = ((ulonglong)uVar4 & 0xff) - 0x7e;
      goto LAB_0007d8e8;
    }
    if (((uint)x & 0x7fffff) == 0) goto LAB_0007d8e8;
                    /* Unresolved local var: u5 offset@[???]
                       Unresolved local var: u5 shift@[???] */
    uVar9 = LZCOUNT((int)x << 9);
                    /* Unresolved local var: bool is_shl@[???] */
    if ((uVar9 & 0x1f) < 0x16) {
      uVar4 = (int)x << ((int)uVar9 + 1U & 0x1f) & 0x7fffff;
    }
    else {
      uVar4 = 0;
    }
    x = (float)(uVar4 | (uint)x & 0x80000000 | 0x3f000000);
    uVar9 = -uVar9 - 0x7e;
    lVar12 = 0x19;
    if ((uVar9 & 0xffffffff) == (uVar8 & 0xffff) << 3) goto LAB_0007d8fc;
  }
  lVar12 = 0x18;
LAB_0007d8fc:
  uVar9 = uVar9 - lVar12;
  uVar16 = uVar9 & ~(longlong)((int)uVar9 >> 0x1f);
  if (0 < (longlong)uVar9) {
    in_f1 = (double)x;
    ldexp__func_83((i32)lVar12,(f32)x);
  }
                    /* Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: u32 sign_bits@[???] */
  uVar9 = (uVar16 & 0xffffffff) >> 5;
  lVar14 = (uVar2 + ~uVar9 & 0x3fffffff) * 4;
  lVar12 = ZEXT48(r) - 4;
  lVar5 = ZEXT48(r) + lVar14;
  lVar15 = ((((uVar8 & 0xfffc) - ((uVar16 & 0xffffffff) >> 3 & 0x1ffffffc)) - 8 & 0xffffffff) >> 2)
           + 1;
  iVar1 = (int)in_f1 >> 0x18;
  do {
    lVar12 = lVar12 + 4;
    *(int *)lVar12 = iVar1;
    lVar15 = lVar15 + -1;
  } while (lVar15 != 0);
  *(int *)(r + (int)lVar14) = iVar1 << ((uint)uVar16 & 0x1f);
  if (uVar9 != 0) {
    lVar12 = ((((uVar16 & 0xffffffff) >> 3 & 0x1ffffffc) - 4 & 0xffffffff) >> 2) + 1;
    do {
      lVar5 = lVar5 + 4;
      *(undefined4 *)lVar5 = 0;
      lVar12 = lVar12 + -1;
    } while (lVar12 != 0);
  }
  puVar7 = (u8 *)0x1;
  if ((uVar8 & 0xffff) != 0) {
    puVar7 = r;
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[DW_OP_breg26(r26): 0; DW_OP_stack_value]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: u8 head@[???]
                       Unresolved local var: u32 write_value@[???] */
  iVar1 = (int)(uVar8 & 0xffff) - (int)((uVar16 & 0xffffffff) >> 3);
  iVar11 = (int)(uVar16 & 7);
  uVar4 = ((int)in_f1 & 0x1ffffffU) << iVar11 | (uint)puVar7[iVar1 + -1] & ~(-1 << iVar11);
  if ((uVar16 & 7) != 7) {
                    /* Unresolved local var: u8 tail@[???] */
    uVar4 = ((uint)puVar7[iVar1 + -4] & -2 << iVar11) << 0x18 | uVar4;
  }
  *(uint *)(puVar7 + iVar1 + -4) = uVar4;
  return;
}

