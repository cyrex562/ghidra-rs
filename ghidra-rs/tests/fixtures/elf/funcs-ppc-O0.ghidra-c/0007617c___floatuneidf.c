
f64 __floatuneidf(u8 *a,usize bits)

{
  ulonglong uVar1;
  ulonglong uVar2;
  longlong lVar3;
  ulonglong uVar4;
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
  uVar1 = (((ulonglong)(bits >> 3) & 0x1fff) - (ulonglong)((bits & 7) == 0)) + uVar2 & -uVar2;
  uVar2 = (uVar1 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: usize clrsb@[???]
                       Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  if ((uint)uVar2 < 2) {
    if (uVar2 == 0) {
      uVar2 = 0x10000;
      goto LAB_000763e8;
    }
    if (uVar2 == 1) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: u32 int@[???] */
      uVar1 = 0x43300000;
      uVar2 = 0x10000;
      goto LAB_000763e8;
    }
  }
  else {
    if ((uint)uVar2 == 2) {
      fVar6 = __floatundidf((u64)in_stack_ffffffe8);
      uVar2 = (ulonglong)fVar6 >> 0x20;
      uVar1 = (ulonglong)fVar6 & 0xffffffff;
      goto LAB_000763e8;
    }
    if (uVar2 == 3) {
      fVar6 = __floatuntidf((u128 *)0x0);
      uVar2 = (ulonglong)fVar6 >> 0x20;
      uVar1 = (ulonglong)fVar6 & 0xffffffff;
      goto LAB_000763e8;
    }
    if (uVar2 == 4) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u128 int@[???]
                       Unresolved local var: u64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u96 int@[???] */
      fVar6 = __floatuntidf(*(u128 **)a);
      uVar2 = (ulonglong)fVar6 >> 0x20;
      uVar1 = (ulonglong)fVar6 & 0xffffffff;
      goto LAB_000763e8;
    }
  }
  uVar1 = uVar1 & 0xffff;
  lVar3 = 0;
                    /* Unresolved local var: usize clsb@[???] */
  if (uVar1 != 0) {
    lVar5 = ZEXT48(a) - 4;
    do {
                    /* Unresolved local var: u32 l@[???] */
      uVar2 = uVar2 - 1;
      lVar5 = lVar5 + 4;
      lVar3 = LZCOUNT(*(int *)lVar5) + lVar3;
      if (*(int *)lVar5 != 0) break;
    } while ((uVar2 & 0xffffffff) != 0);
  }
  uVar4 = uVar1 * 8 - lVar3;
  uVar2 = 0;
  if (0x36 < uVar4) {
    uVar2 = uVar4 - 0x37;
  }
  uVar4 = (uVar2 & 0xffffffff) >> 5;
  if (uVar4 != 0) {
    lVar3 = ZEXT48(a) + uVar1;
    do {
      lVar3 = lVar3 + -4;
      if (*(int *)lVar3 != 0) break;
      uVar4 = uVar4 - 1;
    } while (uVar4 != 0);
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: u3 bit_shift@[???] */
                    /* Unresolved local var: u56 little_val@[???] */
  __floatundidf((u64)in_stack_ffffffe8);
  fVar6 = ldexp__func_29(in_stack_ffffffe8,(i32)uVar2);
  uVar2 = (ulonglong)fVar6 >> 0x20;
  uVar1 = (ulonglong)fVar6 & 0xffffffff;
LAB_000763e8:
  return (f64)CONCAT44((int)uVar2,(int)uVar1);
}

