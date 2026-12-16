
f32 __floatuneisf(u8 *a,usize bits)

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
    uVar3 = 1;
  }
  else {
    uVar3 = (ulonglong)
            (uint)(1 << (0x20U - (int)LZCOUNT(((uint)(((ulonglong)bits + 7 & 0xffffffff) >> 3) &
                                              0x3fff) - 1 & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar3) {
      uVar3 = 8;
    }
  }
  uVar2 = (((ulonglong)(bits >> 3) & 0x1fff) - (ulonglong)((bits & 7) == 0)) + uVar3 & -uVar3;
  uVar3 = (uVar2 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: usize clrsb@[???]
                       Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  if ((uint)uVar3 < 2) {
    if (uVar3 == 0) {
      return 9.18355e-41;
    }
    if (uVar3 == 1) {
      return 9.18355e-41;
    }
  }
  else {
    if ((uint)uVar3 == 2) {
      fVar1 = __floatundisf(CONCAT44(in_stack_ffffffe8,in_stack_ffffffec));
      return fVar1;
    }
    if (uVar3 == 3) {
      fVar1 = __floatuntisf((u128 *)0x0);
      return fVar1;
    }
    if (uVar3 == 4) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u128 int@[???]
                       Unresolved local var: u64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u96 int@[???] */
      fVar1 = __floatuntisf(*(u128 **)a);
      return fVar1;
    }
  }
  uVar2 = uVar2 & 0xffff;
  lVar4 = 0;
                    /* Unresolved local var: usize clsb@[???] */
  if (uVar2 != 0) {
    lVar6 = ZEXT48(a) - 4;
    do {
                    /* Unresolved local var: u32 l@[???] */
      uVar3 = uVar3 - 1;
      lVar6 = lVar6 + 4;
      lVar4 = LZCOUNT(*(int *)lVar6) + lVar4;
      if (*(int *)lVar6 != 0) break;
    } while ((uVar3 & 0xffffffff) != 0);
  }
  uVar5 = uVar2 * 8 - lVar4;
  uVar3 = 0;
  if (0x19 < uVar5) {
    uVar3 = uVar5 - 0x1a;
  }
  uVar5 = (uVar3 & 0xffffffff) >> 5;
  if (uVar5 != 0) {
    lVar4 = ZEXT48(a) + uVar2;
    do {
      lVar4 = lVar4 + -4;
      if (*(int *)lVar4 != 0) break;
      uVar5 = uVar5 - 1;
    } while (uVar5 != 0);
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[DW_OP_breg4(r4): 0; DW_OP_stack_value]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: usize end@[???] */
  fVar1 = ldexp__func_83((i32)uVar3,(f32)(i32)uVar3);
  return fVar1;
}

