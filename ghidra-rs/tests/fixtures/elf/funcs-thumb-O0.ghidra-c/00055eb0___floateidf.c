
f64 __floateidf(u8 *a,usize bits)

{
  uint *puVar1;
  ushort *puVar2;
  ushort uVar3;
  undefined1 auVar4 [16];
  undefined4 extraout_r0;
  ushort *puVar5;
  undefined4 extraout_r0_00;
  undefined4 extraout_r1;
  uint uVar6;
  undefined4 extraout_r1_00;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  int iVar12;
  int iVar13;
  u8 *puVar14;
  bool bVar15;
  uint in_fpscr;
  f64 fVar16;
  undefined1 auVar17 [16];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar7 = 1;
  }
  else {
    uVar7 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar7) {
      uVar7 = 8;
    }
  }
  uVar9 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar9 = uVar9 + 1;
  }
  uVar9 = (uVar9 + uVar7) - 1 & -uVar7;
  uVar7 = (uVar9 & 0xffff) >> 2;
                    /* Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  switch(uVar7) {
  case 0:
    return 0.0;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    fVar16 = (f64)VectorSignedToFloat(*(undefined4 *)a,(byte)(in_fpscr >> 0x16) & 3);
    return fVar16;
  case 2:
    auVar17 = VectorCopyLong(*(undefined8 *)a,4,1);
    auVar4._8_8_ = DAT_000560f8;
    auVar4._0_8_ = DAT_000560f0;
    auVar17 = VectorShiftLeft(auVar17,auVar4,8,1);
    __aeabi_l2d(auVar17._0_8_ | auVar17._8_8_);
    return (f64)CONCAT44(extraout_r1,extraout_r0);
  case 3:
    auVar17._8_8_ = (longlong)*(int *)(a + 8);
    auVar17._0_8_ = *(undefined8 *)a;
    fVar16 = __floattidf((i128)auVar17);
    return fVar16;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: i128 int@[???]
                       Unresolved local var: i64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: i96 int@[???] */
    fVar16 = __floattidf((i128)*(undefined1 (*) [16])a);
    return fVar16;
  }
                    /* Unresolved local var: u32 sign_bits@[???]
                       Unresolved local var: usize clsb@[???] */
  iVar10 = 0;
  if ((uVar9 & 0xffff) != 0) {
    iVar12 = uVar7 - 1;
    iVar10 = 0;
    iVar13 = iVar12;
    do {
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
      iVar10 = LZCOUNT(*(uint *)(a + iVar13 * 4) ^ *(int *)(a + iVar12 * 4) >> 0x1f) + iVar10;
      if (*(uint *)(a + iVar13 * 4) != *(int *)(a + iVar12 * 4) >> 0x1f) break;
      bVar15 = iVar13 != 0;
      iVar13 = iVar13 + -1;
    } while (bVar15);
  }
  uVar8 = ((uVar9 & 0xffff) << 3 | 1) - iVar10;
  uVar7 = 0;
  if (0x37 < uVar8) {
    uVar7 = uVar8 - 0x38;
  }
  uVar8 = uVar7 >> 5;
  if (uVar8 != 0) {
    iVar10 = uVar8 << 2;
    puVar14 = a;
    do {
      if (*(int *)puVar14 != 0) {
        uVar8 = 1;
        goto LAB_0005607c;
      }
      iVar10 = iVar10 + -4;
      puVar14 = puVar14 + 4;
    } while (iVar10 != 0);
  }
  uVar8 = (uint)((*(uint *)(a + uVar8 * 4) & ~(-1 << (uVar7 & 0x1f))) != 0);
LAB_0005607c:
  if ((uVar9 & 0xffff) == 0) {
    a = (u8 *)0x1;
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[DW_OP_breg8(r8): 0; DW_OP_stack_value]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u56 val@[???] */
                    /* Unresolved local var: u56 little_val@[???] */
  puVar5 = (ushort *)(a + (uVar7 >> 3));
  uVar3 = *puVar5;
  uVar9 = uVar7 & 7;
  puVar1 = (uint *)(puVar5 + 1);
  puVar2 = puVar5 + 3;
                    /* Unresolved local var: u56 tail_truncated@[???]
                       Unresolved local var: u6 tail_bits@[???] */
  if (uVar9 != 0) {
    puVar5 = (ushort *)(uint)*(byte *)((int)puVar5 + 7);
  }
  uVar11 = *puVar1 >> 0x10 | (uint)(byte)*puVar2 << 0x10;
  uVar6 = uVar11 >> uVar9;
  if (uVar9 != 0) {
    uVar6 = uVar6 | (int)puVar5 << (0x38 - uVar9 & 0x1f);
  }
  __aeabi_l2d(CONCAT44((int)(uVar6 << 8) >> 8,
                       ((uint)uVar3 | *puVar1 << 0x10) >> uVar9 | (uVar11 << 1) << (uVar9 ^ 0x1f) |
                       uVar8));
  fVar16 = ldexp__func_38((f64)CONCAT44(extraout_r1_00,extraout_r0_00),uVar7);
  return fVar16;
}

