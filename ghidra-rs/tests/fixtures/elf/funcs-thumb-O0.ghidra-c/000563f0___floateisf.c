
f32 __floateisf(u8 *a,usize bits)

{
  f32 extraout_r0;
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  u8 *puVar5;
  int iVar6;
  int iVar7;
  bool bVar8;
  uint in_fpscr;
  f32 fVar9;
  undefined1 auVar10 [16];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar3 = 1;
  }
  else {
    uVar3 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar3) {
      uVar3 = 8;
    }
  }
  uVar4 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar4 = uVar4 + 1;
  }
  uVar4 = (uVar4 + uVar3) - 1 & -uVar3;
  uVar3 = (uVar4 & 0xffff) >> 2;
                    /* Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  switch(uVar3) {
  case 0:
    return 0.0;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    fVar9 = (f32)VectorSignedToFloat(*(undefined4 *)a,(byte)(in_fpscr >> 0x16) & 3);
    return fVar9;
  case 2:
    auVar10 = VectorCopyLong(*(undefined8 *)a,4,1);
    auVar10 = VectorShiftLeft(auVar10,ZEXT816(0x20) << 0x40,8,1);
    __aeabi_l2f(auVar10._0_8_ | auVar10._8_8_);
    return extraout_r0;
  case 3:
    auVar10._8_8_ = (longlong)*(int *)(a + 8);
    auVar10._0_8_ = *(undefined8 *)a;
    fVar9 = __floattisf((i128)auVar10);
    return fVar9;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: i128 int@[???]
                       Unresolved local var: i64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: i96 int@[???] */
    fVar9 = __floattisf((i128)*(undefined1 (*) [16])a);
    return fVar9;
  }
                    /* Unresolved local var: u32 sign_bits@[???]
                       Unresolved local var: usize clsb@[???] */
  iVar1 = 0;
  if ((uVar4 & 0xffff) != 0) {
    iVar6 = uVar3 - 1;
    iVar1 = 0;
    iVar7 = iVar6;
    do {
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
      iVar1 = LZCOUNT(*(uint *)(a + iVar7 * 4) ^ *(int *)(a + iVar6 * 4) >> 0x1f) + iVar1;
      if (*(uint *)(a + iVar7 * 4) != *(int *)(a + iVar6 * 4) >> 0x1f) break;
      bVar8 = iVar7 != 0;
      iVar7 = iVar7 + -1;
    } while (bVar8);
  }
  uVar2 = ((uVar4 & 0xffff) << 3 | 1) - iVar1;
  uVar3 = 0;
  if (0x1a < uVar2) {
    uVar3 = uVar2 - 0x1b;
  }
  uVar2 = uVar3 >> 5;
  if (uVar2 != 0) {
    iVar1 = uVar2 << 2;
    puVar5 = a;
    do {
      if (*(int *)puVar5 != 0) {
        uVar2 = 1;
        goto LAB_000565bc;
      }
      iVar1 = iVar1 + -4;
      puVar5 = puVar5 + 4;
    } while (iVar1 != 0);
  }
  uVar2 = (uint)((*(uint *)(a + uVar2 * 4) & ~(-1 << (uVar3 & 0x1f))) != 0);
LAB_000565bc:
  if ((uVar4 & 0xffff) == 0) {
    a = (u8 *)0x1;
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u3 bit_shift@[???] */
  uVar4 = *(uint *)(a + (uVar3 >> 3)) >> (uVar3 & 7);
  if (5 < (uVar3 & 7)) {
                    /* Unresolved local var: u5 tail_bits@[???]
                       Unresolved local var: u27 tail_truncated@[???] */
    uVar4 = uVar4 | (uint)(byte)*(uint *)((int)(a + (uVar3 >> 3)) + 4) <<
                    (0x1b - (uVar3 + 3 & 7) & 0xff);
  }
  fVar9 = (f32)VectorSignedToFloat((int)((uVar4 | uVar2) << 5) >> 5,(byte)(in_fpscr >> 0x16) & 3);
  fVar9 = ldexp__func_92(fVar9,uVar3);
  return fVar9;
}

