
f64 __floatuneidf(u8 *a,usize bits)

{
  undefined4 extraout_r0;
  ushort *puVar1;
  undefined4 extraout_r0_00;
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  u8 *puVar6;
  uint uVar7;
  uint uVar8;
  uint in_fpscr;
  f64 fVar9;
  undefined1 auVar10 [16];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar2 = 1;
  }
  else {
    uVar2 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar2) {
      uVar2 = 8;
    }
  }
  uVar4 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar4 = uVar4 + 1;
  }
  uVar4 = (uVar4 + uVar2) - 1 & -uVar2;
  uVar3 = uVar4 & 0xffff;
  uVar2 = uVar3 >> 2;
                    /* Unresolved local var: usize clrsb@[???]
                       Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  switch(uVar2) {
  case 0:
    return 0.0;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    fVar9 = (f64)VectorUnsignedToFloat(*(undefined4 *)a,(byte)(in_fpscr >> 0x16) & 3);
    return fVar9;
  case 2:
    auVar10 = VectorCopyLong(*(undefined8 *)a,4,1);
    auVar10 = VectorShiftLeft(auVar10,ZEXT816(0x20) << 0x40,8,1);
    __aeabi_ul2d(auVar10._0_8_ | auVar10._8_8_);
    return (f64)CONCAT44(extraout_r1,extraout_r0);
  case 3:
    auVar10._12_4_ = 0;
    auVar10._0_12_ = *(undefined1 (*) [12])a;
    fVar9 = __floatuntidf((u128)auVar10);
    return fVar9;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u128 int@[???]
                       Unresolved local var: u64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u96 int@[???] */
    fVar9 = __floatuntidf((u128)*(undefined1 (*) [16])a);
    return fVar9;
  }
                    /* Unresolved local var: usize clsb@[???] */
  iVar5 = 0;
  if ((uVar4 & 0xffff) != 0) {
    puVar6 = a + uVar3;
    iVar5 = 0;
    do {
      uVar2 = uVar2 - 1;
      puVar6 = puVar6 + -4;
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
      iVar5 = LZCOUNT(*(int *)puVar6) + iVar5;
      if (*(int *)puVar6 != 0) break;
    } while (uVar2 != 0);
  }
  uVar3 = uVar3 * 8 - iVar5;
  uVar2 = 0;
  if (0x36 < uVar3) {
    uVar2 = uVar3 - 0x37;
  }
  uVar3 = uVar2 >> 5;
  if (uVar3 != 0) {
    iVar5 = uVar3 << 2;
    puVar6 = a;
    do {
      if (*(int *)puVar6 != 0) {
        uVar3 = 1;
        goto LAB_000537f0;
      }
      iVar5 = iVar5 + -4;
      puVar6 = puVar6 + 4;
    } while (iVar5 != 0);
  }
  uVar3 = (uint)((*(uint *)(a + uVar3 * 4) & ~(-1 << (uVar2 & 0x1f))) != 0);
LAB_000537f0:
  if ((uVar4 & 0xffff) == 0) {
    a = (u8 *)0x1;
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u3 bit_shift@[???] */
                    /* Unresolved local var: u56 little_val@[???] */
  puVar1 = (ushort *)(a + (uVar2 >> 3));
  uVar8 = uVar2 & 7;
  uVar7 = *(uint *)(puVar1 + 1) >> 0x10 | (uint)(byte)puVar1[3] << 0x10;
  uVar4 = uVar7 >> uVar8;
  if (1 < uVar8) {
                    /* Unresolved local var: u55 tail_truncated@[???] */
    uVar4 = uVar4 | (uint)*(byte *)((int)puVar1 + 7) << (-uVar2 & 0x17 | 0x10);
  }
  __aeabi_ul2d(CONCAT44(uVar4,((uint)*puVar1 | *(uint *)(puVar1 + 1) << 0x10) >> uVar8 |
                              (uVar7 << 1) << (uVar8 ^ 0x1f) | uVar3) & 0x7fffffffffffff);
  fVar9 = ldexp__func_38((f64)CONCAT44(extraout_r1_00,extraout_r0_00),uVar2);
  return fVar9;
}

