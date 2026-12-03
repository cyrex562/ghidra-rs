
f32 __floatuneisf(u8 *a,usize bits)

{
  f32 extraout_r0;
  uint *puVar1;
  int iVar2;
  u8 *puVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint in_fpscr;
  f32 fVar8;
  undefined1 auVar9 [16];
  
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
  uVar7 = (uVar5 + uVar4) - 1 & -uVar4;
  uVar5 = uVar7 & 0xffff;
  uVar4 = uVar5 >> 2;
                    /* Unresolved local var: usize clrsb@[???]
                       Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  switch(uVar4) {
  case 0:
    return 0.0;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    fVar8 = (f32)VectorUnsignedToFloat(*(undefined4 *)a,(byte)(in_fpscr >> 0x16) & 3);
    return fVar8;
  case 2:
    auVar9 = VectorCopyLong(*(undefined8 *)a,4,1);
    auVar9 = VectorShiftLeft(auVar9,ZEXT816(0x20) << 0x40,8,1);
    __aeabi_ul2f(auVar9._0_8_ | auVar9._8_8_);
    return extraout_r0;
  case 3:
    auVar9._12_4_ = 0;
    auVar9._0_12_ = *(undefined1 (*) [12])a;
    fVar8 = __floatuntisf((u128)auVar9);
    return fVar8;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u128 int@[???]
                       Unresolved local var: u64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u96 int@[???] */
    fVar8 = __floatuntisf((u128)*(undefined1 (*) [16])a);
    return fVar8;
  }
                    /* Unresolved local var: usize clsb@[???] */
  iVar2 = 0;
  if ((uVar7 & 0xffff) != 0) {
    puVar3 = a + uVar5;
    iVar2 = 0;
    do {
      uVar4 = uVar4 - 1;
      puVar3 = puVar3 + -4;
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
      iVar2 = LZCOUNT(*(int *)puVar3) + iVar2;
      if (*(int *)puVar3 != 0) break;
    } while (uVar4 != 0);
  }
  uVar5 = uVar5 * 8 - iVar2;
  uVar4 = 0;
  if (0x19 < uVar5) {
    uVar4 = uVar5 - 0x1a;
  }
  uVar5 = uVar4 >> 5;
  if (uVar5 != 0) {
    iVar2 = uVar5 << 2;
    puVar3 = a;
    do {
      if (*(int *)puVar3 != 0) {
        uVar5 = 1;
        goto LAB_00053cd0;
      }
      iVar2 = iVar2 + -4;
      puVar3 = puVar3 + 4;
    } while (iVar2 != 0);
  }
  uVar5 = (uint)((*(uint *)(a + uVar5 * 4) & ~(-1 << (uVar4 & 0x1f))) != 0);
LAB_00053cd0:
  if ((uVar7 & 0xffff) == 0) {
    a = (u8 *)0x1;
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[DW_OP_breg12(r12): 0; DW_OP_stack_value]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???] */
  uVar6 = uVar4 & 7;
  puVar1 = (uint *)(a + (uVar4 >> 3));
  uVar7 = *puVar1;
                    /* Unresolved local var: u5 tail_bits@[???]
                       Unresolved local var: u8 tail_byte@[???]
                       Unresolved local var: u26 tail_truncated@[???] */
  if (uVar6 == 7) {
    puVar1 = (uint *)(uint)(byte)puVar1[1];
  }
  uVar7 = uVar7 >> uVar6;
  if (uVar6 == 7) {
    uVar7 = uVar7 | (int)puVar1 << 0x19;
  }
  fVar8 = (f32)VectorUnsignedToFloat(uVar7 & 0x3ffffff | uVar5,(byte)(in_fpscr >> 0x16) & 3);
  fVar8 = ldexp__func_92(fVar8,uVar4);
  return fVar8;
}

