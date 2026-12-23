
f32 __floateisf(u8 *a,usize bits)

{
  f32 fVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  longlong lVar4;
  ulonglong uVar5;
  longlong lVar6;
  undefined4 in_stack_ffffffe8;
  undefined4 in_stack_ffffffec;
  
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
  uVar3 = (((ulonglong)(bits >> 3) & 0x1fff) - (ulonglong)((bits & 7) == 0)) + uVar2 & -uVar2;
  uVar2 = (uVar3 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  if ((uint)uVar2 < 2) {
    if (uVar2 == 0) {
      return 9.18355e-41;
    }
    if (uVar2 == 1) {
      return 9.18355e-41;
    }
  }
  else {
    if ((uint)uVar2 == 2) {
      fVar1 = __floatdisf(CONCAT44(in_stack_ffffffe8,in_stack_ffffffec));
      return fVar1;
    }
    if (uVar2 == 3) {
      fVar1 = __floattisf((i128 *)(*(int *)a >> 0x1f));
      return fVar1;
    }
    if (uVar2 == 4) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: i128 int@[???]
                       Unresolved local var: i64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: i96 int@[???] */
      fVar1 = __floattisf(*(i128 **)a);
      return fVar1;
    }
  }
  lVar4 = 0;
                    /* Unresolved local var: u32 sign_bits@[???]
                       Unresolved local var: usize clsb@[???] */
  if ((uVar3 & 0xffff) != 0) {
    lVar6 = ZEXT48(a) - 4;
    lVar4 = 0;
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
    do {
      uVar2 = uVar2 - 1;
      lVar6 = lVar6 + 4;
      lVar4 = LZCOUNT(*(uint *)lVar6 ^ *(int *)a >> 0x1f) + lVar4;
      if (*(uint *)lVar6 != *(int *)a >> 0x1f) break;
    } while ((uVar2 & 0xffffffff) != 0);
  }
  uVar5 = ((uVar3 & 0xffff) << 3 | 1) - lVar4;
  uVar2 = 0;
  if (0x1a < uVar5) {
    uVar2 = uVar5 - 0x1b;
  }
  uVar5 = (uVar2 & 0xffffffff) >> 5;
  if (uVar5 != 0) {
    lVar4 = ZEXT48(a) + (uVar3 & 0xfffc);
    do {
      lVar4 = lVar4 + -4;
      if (*(int *)lVar4 != 0) break;
      uVar5 = uVar5 - 1;
    } while (uVar5 != 0);
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: u3 bit_shift@[???] */
  fVar1 = ldexp__func_83((i32)uVar2,(f32)(i32)uVar2);
  return fVar1;
}

