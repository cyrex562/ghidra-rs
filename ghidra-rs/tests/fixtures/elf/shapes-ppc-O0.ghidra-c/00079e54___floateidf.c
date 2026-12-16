
f64 __floateidf(u8 *a,usize bits)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  longlong lVar4;
  longlong lVar5;
  f64 fVar6;
  f64 in_stack_ffffffe8;
  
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
  uVar1 = (((ulonglong)(bits >> 3) & 0x1fff) - (ulonglong)((bits & 7) == 0)) + uVar2;
  uVar3 = uVar1 & -uVar2;
  uVar2 = (uVar3 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  if ((uint)uVar2 < 2) {
    if (uVar2 == 0) {
      uVar2 = 0x10000;
      goto LAB_0007a0cc;
    }
    if (uVar2 == 1) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: i32 int@[???] */
      uVar1 = 0x43300000;
      uVar2 = 0x10000;
      goto LAB_0007a0cc;
    }
  }
  else {
    if ((uint)uVar2 == 2) {
      fVar6 = __floatdidf((i64)in_stack_ffffffe8);
      uVar2 = (ulonglong)fVar6 >> 0x20;
      uVar1 = (ulonglong)fVar6 & 0xffffffff;
      goto LAB_0007a0cc;
    }
    if (uVar2 == 3) {
      fVar6 = __floattidf((i128 *)(*(int *)a >> 0x1f));
      uVar2 = (ulonglong)fVar6 >> 0x20;
      uVar1 = (ulonglong)fVar6 & 0xffffffff;
      goto LAB_0007a0cc;
    }
    if (uVar2 == 4) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: i128 int@[???]
                       Unresolved local var: i64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: i96 int@[???] */
      fVar6 = __floattidf(*(i128 **)a);
      uVar2 = (ulonglong)fVar6 >> 0x20;
      uVar1 = (ulonglong)fVar6 & 0xffffffff;
      goto LAB_0007a0cc;
    }
  }
  lVar4 = 0;
                    /* Unresolved local var: u32 sign_bits@[???]
                       Unresolved local var: usize clsb@[???] */
  if ((uVar3 & 0xffff) != 0) {
    lVar5 = ZEXT48(a) - 4;
    lVar4 = 0;
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
    do {
      uVar2 = uVar2 - 1;
      lVar5 = lVar5 + 4;
      lVar4 = LZCOUNT(*(uint *)lVar5 ^ *(int *)a >> 0x1f) + lVar4;
      if (*(uint *)lVar5 != *(int *)a >> 0x1f) break;
    } while ((uVar2 & 0xffffffff) != 0);
  }
  uVar1 = ((uVar3 & 0xffff) << 3 | 1) - lVar4;
  uVar2 = 0;
  if (0x37 < uVar1) {
    uVar2 = uVar1 - 0x38;
  }
  uVar1 = (uVar2 & 0xffffffff) >> 5;
  if (uVar1 != 0) {
    lVar4 = ZEXT48(a) + (uVar3 & 0xfffc);
    do {
      lVar4 = lVar4 + -4;
      if (*(int *)lVar4 != 0) break;
      uVar1 = uVar1 - 1;
    } while (uVar1 != 0);
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[DW_OP_breg30(r30): 0; DW_OP_stack_value]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: u56 val@[???] */
  __floatdidf((i64)in_stack_ffffffe8);
  fVar6 = ldexp__func_29(in_stack_ffffffe8,(i32)uVar2);
  uVar2 = (ulonglong)fVar6 >> 0x20;
  uVar1 = (ulonglong)fVar6 & 0xffffffff;
LAB_0007a0cc:
  return (f64)CONCAT44((int)uVar2,(int)uVar1);
}

