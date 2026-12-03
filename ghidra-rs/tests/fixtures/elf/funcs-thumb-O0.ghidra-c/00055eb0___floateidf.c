
f64 __floateidf(u8 *a,usize bits)

{
  uint *puVar1;
  ushort *puVar2;
  ushort uVar3;
  undefined4 extraout_r0;
  ushort *puVar4;
  undefined4 extraout_r0_00;
  undefined4 extraout_r1;
  uint uVar5;
  undefined4 extraout_r1_00;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  int iVar11;
  int iVar12;
  u8 *puVar13;
  bool bVar14;
  uint in_fpscr;
  f64 fVar15;
  undefined1 auVar16 [16];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar6 = 1;
  }
  else {
    uVar6 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar6) {
      uVar6 = 8;
    }
  }
  uVar8 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar8 = uVar8 + 1;
  }
  uVar8 = (uVar8 + uVar6) - 1 & -uVar6;
  uVar6 = (uVar8 & 0xffff) >> 2;
                    /* Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  switch(uVar6) {
  case 0:
    return 0.0;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    fVar15 = (f64)VectorSignedToFloat(*(undefined4 *)a,(byte)(in_fpscr >> 0x16) & 3);
    return fVar15;
  case 2:
    auVar16 = VectorCopyLong(*(undefined8 *)a,4,1);
    auVar16 = VectorShiftLeft(auVar16,ZEXT816(0x20) << 0x40,8,1);
    __aeabi_l2d(auVar16._0_8_ | auVar16._8_8_);
    return (f64)CONCAT44(extraout_r1,extraout_r0);
  case 3:
    auVar16._8_8_ = (longlong)*(int *)(a + 8);
    auVar16._0_8_ = *(undefined8 *)a;
    fVar15 = __floattidf((i128)auVar16);
    return fVar15;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: i128 int@[???]
                       Unresolved local var: i64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: i96 int@[???] */
    fVar15 = __floattidf((i128)*(undefined1 (*) [16])a);
    return fVar15;
  }
                    /* Unresolved local var: u32 sign_bits@[???]
                       Unresolved local var: usize clsb@[???] */
  iVar9 = 0;
  if ((uVar8 & 0xffff) != 0) {
    iVar11 = uVar6 - 1;
    iVar9 = 0;
    iVar12 = iVar11;
    do {
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
      iVar9 = LZCOUNT(*(uint *)(a + iVar12 * 4) ^ *(int *)(a + iVar11 * 4) >> 0x1f) + iVar9;
      if (*(uint *)(a + iVar12 * 4) != *(int *)(a + iVar11 * 4) >> 0x1f) break;
      bVar14 = iVar12 != 0;
      iVar12 = iVar12 + -1;
    } while (bVar14);
  }
  uVar7 = ((uVar8 & 0xffff) << 3 | 1) - iVar9;
  uVar6 = 0;
  if (0x37 < uVar7) {
    uVar6 = uVar7 - 0x38;
  }
  uVar7 = uVar6 >> 5;
  if (uVar7 != 0) {
    iVar9 = uVar7 << 2;
    puVar13 = a;
    do {
      if (*(int *)puVar13 != 0) {
        uVar7 = 1;
        goto LAB_0005607c;
      }
      iVar9 = iVar9 + -4;
      puVar13 = puVar13 + 4;
    } while (iVar9 != 0);
  }
  uVar7 = (uint)((*(uint *)(a + uVar7 * 4) & ~(-1 << (uVar6 & 0x1f))) != 0);
LAB_0005607c:
  if ((uVar8 & 0xffff) == 0) {
    a = (u8 *)0x1;
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[DW_OP_breg8(r8): 0; DW_OP_stack_value]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u56 val@[???] */
                    /* Unresolved local var: u56 little_val@[???] */
  puVar4 = (ushort *)(a + (uVar6 >> 3));
  uVar3 = *puVar4;
  uVar8 = uVar6 & 7;
  puVar1 = (uint *)(puVar4 + 1);
  puVar2 = puVar4 + 3;
                    /* Unresolved local var: u56 tail_truncated@[???]
                       Unresolved local var: u6 tail_bits@[???] */
  if (uVar8 != 0) {
    puVar4 = (ushort *)(uint)*(byte *)((int)puVar4 + 7);
  }
  uVar10 = *puVar1 >> 0x10 | (uint)(byte)*puVar2 << 0x10;
  uVar5 = uVar10 >> uVar8;
  if (uVar8 != 0) {
    uVar5 = uVar5 | (int)puVar4 << (0x38 - uVar8 & 0x1f);
  }
  __aeabi_l2d(CONCAT44((int)(uVar5 << 8) >> 8,
                       ((uint)uVar3 | *puVar1 << 0x10) >> uVar8 | (uVar10 << 1) << (uVar8 ^ 0x1f) |
                       uVar7));
  fVar15 = ldexp__func_38((f64)CONCAT44(extraout_r1_00,extraout_r0_00),uVar6);
  return fVar15;
}

