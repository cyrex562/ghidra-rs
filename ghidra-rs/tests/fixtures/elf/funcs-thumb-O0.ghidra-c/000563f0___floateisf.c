
f32 __floateisf(u8 *a,usize bits)

{
  undefined1 auVar1 [16];
  f32 extraout_r0;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  u8 *puVar6;
  int iVar7;
  int iVar8;
  bool bVar9;
  uint in_fpscr;
  f32 fVar10;
  undefined1 auVar11 [16];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar4 = 1;
  }
  else {
    uVar4 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar4) {
      uVar4 = 8;
    }
  }
  uVar5 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar5 = uVar5 + 1;
  }
  uVar5 = (uVar5 + uVar4) - 1 & -uVar4;
  uVar4 = (uVar5 & 0xffff) >> 2;
                    /* Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  switch(uVar4) {
  case 0:
    return DAT_00056620;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    fVar10 = (f32)VectorSignedToFloat(*(undefined4 *)a,(byte)(in_fpscr >> 0x16) & 3);
    return fVar10;
  case 2:
    auVar11 = VectorCopyLong(*(undefined8 *)a,4,1);
    auVar1._8_8_ = DAT_00056618;
    auVar1._0_8_ = DAT_00056610;
    auVar11 = VectorShiftLeft(auVar11,auVar1,8,1);
    __aeabi_l2f(auVar11._0_8_ | auVar11._8_8_);
    return extraout_r0;
  case 3:
    auVar11._8_8_ = (longlong)*(int *)(a + 8);
    auVar11._0_8_ = *(undefined8 *)a;
    fVar10 = __floattisf((i128)auVar11);
    return fVar10;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: i128 int@[???]
                       Unresolved local var: i64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: i96 int@[???] */
    fVar10 = __floattisf((i128)*(undefined1 (*) [16])a);
    return fVar10;
  }
                    /* Unresolved local var: u32 sign_bits@[???]
                       Unresolved local var: usize clsb@[???] */
  iVar2 = 0;
  if ((uVar5 & 0xffff) != 0) {
    iVar7 = uVar4 - 1;
    iVar2 = 0;
    iVar8 = iVar7;
    do {
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
      iVar2 = LZCOUNT(*(uint *)(a + iVar8 * 4) ^ *(int *)(a + iVar7 * 4) >> 0x1f) + iVar2;
      if (*(uint *)(a + iVar8 * 4) != *(int *)(a + iVar7 * 4) >> 0x1f) break;
      bVar9 = iVar8 != 0;
      iVar8 = iVar8 + -1;
    } while (bVar9);
  }
  uVar3 = ((uVar5 & 0xffff) << 3 | 1) - iVar2;
  uVar4 = 0;
  if (0x1a < uVar3) {
    uVar4 = uVar3 - 0x1b;
  }
  uVar3 = uVar4 >> 5;
  if (uVar3 != 0) {
    iVar2 = uVar3 << 2;
    puVar6 = a;
    do {
      if (*(int *)puVar6 != 0) {
        uVar3 = 1;
        goto LAB_000565bc;
      }
      iVar2 = iVar2 + -4;
      puVar6 = puVar6 + 4;
    } while (iVar2 != 0);
  }
  uVar3 = (uint)((*(uint *)(a + uVar3 * 4) & ~(-1 << (uVar4 & 0x1f))) != 0);
LAB_000565bc:
  if ((uVar5 & 0xffff) == 0) {
    a = (u8 *)0x1;
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u3 bit_shift@[???] */
  uVar5 = *(uint *)(a + (uVar4 >> 3)) >> (uVar4 & 7);
  if (5 < (uVar4 & 7)) {
                    /* Unresolved local var: u5 tail_bits@[???]
                       Unresolved local var: u27 tail_truncated@[???] */
    uVar5 = uVar5 | (uint)(byte)*(uint *)((int)(a + (uVar4 >> 3)) + 4) <<
                    (0x1b - (uVar4 + 3 & 7) & 0xff);
  }
  fVar10 = (f32)VectorSignedToFloat((int)((uVar5 | uVar3) << 5) >> 5,(byte)(in_fpscr >> 0x16) & 3);
  fVar10 = ldexp__func_92(fVar10,uVar4);
  return fVar10;
}

