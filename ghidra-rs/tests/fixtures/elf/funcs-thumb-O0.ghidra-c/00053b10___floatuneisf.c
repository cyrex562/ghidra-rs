
f32 __floatuneisf(u8 *a,usize bits)

{
  undefined1 auVar1 [16];
  f32 extraout_r0;
  uint *puVar2;
  int iVar3;
  u8 *puVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint in_fpscr;
  f32 fVar9;
  undefined1 auVar10 [16];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar5 = 1;
  }
  else {
    uVar5 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar5) {
      uVar5 = 8;
    }
  }
  uVar6 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar6 = uVar6 + 1;
  }
  uVar8 = (uVar6 + uVar5) - 1 & -uVar5;
  uVar6 = uVar8 & 0xffff;
  uVar5 = uVar6 >> 2;
                    /* Unresolved local var: usize clrsb@[???]
                       Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  switch(uVar5) {
  case 0:
    return DAT_00053d30;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    fVar9 = (f32)VectorUnsignedToFloat(*(undefined4 *)a,(byte)(in_fpscr >> 0x16) & 3);
    return fVar9;
  case 2:
    auVar10 = VectorCopyLong(*(undefined8 *)a,4,1);
    auVar1._8_8_ = DAT_00053d28;
    auVar1._0_8_ = DAT_00053d20;
    auVar10 = VectorShiftLeft(auVar10,auVar1,8,1);
    __aeabi_ul2f(auVar10._0_8_ | auVar10._8_8_);
    return extraout_r0;
  case 3:
    auVar10._12_4_ = 0;
    auVar10._0_12_ = *(undefined1 (*) [12])a;
    fVar9 = __floatuntisf((u128)auVar10);
    return fVar9;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u128 int@[???]
                       Unresolved local var: u64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u96 int@[???] */
    fVar9 = __floatuntisf((u128)*(undefined1 (*) [16])a);
    return fVar9;
  }
                    /* Unresolved local var: usize clsb@[???] */
  iVar3 = 0;
  if ((uVar8 & 0xffff) != 0) {
    puVar4 = a + uVar6;
    iVar3 = 0;
    do {
      uVar5 = uVar5 - 1;
      puVar4 = puVar4 + -4;
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
      iVar3 = LZCOUNT(*(int *)puVar4) + iVar3;
      if (*(int *)puVar4 != 0) break;
    } while (uVar5 != 0);
  }
  uVar6 = uVar6 * 8 - iVar3;
  uVar5 = 0;
  if (0x19 < uVar6) {
    uVar5 = uVar6 - 0x1a;
  }
  uVar6 = uVar5 >> 5;
  if (uVar6 != 0) {
    iVar3 = uVar6 << 2;
    puVar4 = a;
    do {
      if (*(int *)puVar4 != 0) {
        uVar6 = 1;
        goto LAB_00053cd0;
      }
      iVar3 = iVar3 + -4;
      puVar4 = puVar4 + 4;
    } while (iVar3 != 0);
  }
  uVar6 = (uint)((*(uint *)(a + uVar6 * 4) & ~(-1 << (uVar5 & 0x1f))) != 0);
LAB_00053cd0:
  if ((uVar8 & 0xffff) == 0) {
    a = (u8 *)0x1;
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[DW_OP_breg12(r12): 0; DW_OP_stack_value]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???] */
  uVar7 = uVar5 & 7;
  puVar2 = (uint *)(a + (uVar5 >> 3));
  uVar8 = *puVar2;
                    /* Unresolved local var: u5 tail_bits@[???]
                       Unresolved local var: u8 tail_byte@[???]
                       Unresolved local var: u26 tail_truncated@[???] */
  if (uVar7 == 7) {
    puVar2 = (uint *)(uint)(byte)puVar2[1];
  }
  uVar8 = uVar8 >> uVar7;
  if (uVar7 == 7) {
    uVar8 = uVar8 | (int)puVar2 << 0x19;
  }
  fVar9 = (f32)VectorUnsignedToFloat(uVar8 & 0x3ffffff | uVar6,(byte)(in_fpscr >> 0x16) & 3);
  fVar9 = ldexp__func_92(fVar9,uVar5);
  return fVar9;
}

