
f64 __floatuneidf(u8 *a,usize bits)

{
  undefined1 auVar1 [16];
  undefined4 extraout_r0;
  ushort *puVar2;
  undefined4 extraout_r0_00;
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  u8 *puVar7;
  uint uVar8;
  uint uVar9;
  uint in_fpscr;
  f64 fVar10;
  undefined1 auVar11 [16];
  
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
  uVar5 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar5 = uVar5 + 1;
  }
  uVar5 = (uVar5 + uVar3) - 1 & -uVar3;
  uVar4 = uVar5 & 0xffff;
  uVar3 = uVar4 >> 2;
                    /* Unresolved local var: usize clrsb@[???]
                       Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  switch(uVar3) {
  case 0:
    return 0.0;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    fVar10 = (f64)VectorUnsignedToFloat(*(undefined4 *)a,(byte)(in_fpscr >> 0x16) & 3);
    return fVar10;
  case 2:
    auVar11 = VectorCopyLong(*(undefined8 *)a,4,1);
    auVar1._8_8_ = DAT_00053878;
    auVar1._0_8_ = DAT_00053870;
    auVar11 = VectorShiftLeft(auVar11,auVar1,8,1);
    __aeabi_ul2d(auVar11._0_8_ | auVar11._8_8_);
    return (f64)CONCAT44(extraout_r1,extraout_r0);
  case 3:
    auVar11._12_4_ = 0;
    auVar11._0_12_ = *(undefined1 (*) [12])a;
    fVar10 = __floatuntidf((u128)auVar11);
    return fVar10;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u128 int@[???]
                       Unresolved local var: u64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u96 int@[???] */
    fVar10 = __floatuntidf((u128)*(undefined1 (*) [16])a);
    return fVar10;
  }
                    /* Unresolved local var: usize clsb@[???] */
  iVar6 = 0;
  if ((uVar5 & 0xffff) != 0) {
    puVar7 = a + uVar4;
    iVar6 = 0;
    do {
      uVar3 = uVar3 - 1;
      puVar7 = puVar7 + -4;
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
      iVar6 = LZCOUNT(*(int *)puVar7) + iVar6;
      if (*(int *)puVar7 != 0) break;
    } while (uVar3 != 0);
  }
  uVar4 = uVar4 * 8 - iVar6;
  uVar3 = 0;
  if (0x36 < uVar4) {
    uVar3 = uVar4 - 0x37;
  }
  uVar4 = uVar3 >> 5;
  if (uVar4 != 0) {
    iVar6 = uVar4 << 2;
    puVar7 = a;
    do {
      if (*(int *)puVar7 != 0) {
        uVar4 = 1;
        goto LAB_000537f0;
      }
      iVar6 = iVar6 + -4;
      puVar7 = puVar7 + 4;
    } while (iVar6 != 0);
  }
  uVar4 = (uint)((*(uint *)(a + uVar4 * 4) & ~(-1 << (uVar3 & 0x1f))) != 0);
LAB_000537f0:
  if ((uVar5 & 0xffff) == 0) {
    a = (u8 *)0x1;
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u3 bit_shift@[???] */
                    /* Unresolved local var: u56 little_val@[???] */
  puVar2 = (ushort *)(a + (uVar3 >> 3));
  uVar9 = uVar3 & 7;
  uVar8 = *(uint *)(puVar2 + 1) >> 0x10 | (uint)(byte)puVar2[3] << 0x10;
  uVar5 = uVar8 >> uVar9;
  if (1 < uVar9) {
                    /* Unresolved local var: u55 tail_truncated@[???] */
    uVar5 = uVar5 | (uint)*(byte *)((int)puVar2 + 7) << (-uVar3 & 0x17 | 0x10);
  }
  __aeabi_ul2d(CONCAT44(uVar5,((uint)*puVar2 | *(uint *)(puVar2 + 1) << 0x10) >> uVar9 |
                              (uVar8 << 1) << (uVar9 ^ 0x1f) | uVar4) & 0x7fffffffffffff);
  fVar10 = ldexp__func_38((f64)CONCAT44(extraout_r1_00,extraout_r0_00),uVar3);
  return fVar10;
}

