
f16 __floatuneihf(u8 *a,usize bits)

{
  u16 uVar1;
  f16 fVar2;
  f32 extraout_r0;
  undefined4 uVar3;
  uint uVar4;
  uint uVar5;
  undefined4 uVar6;
  uint uVar7;
  undefined4 uVar8;
  int iVar9;
  u8 *puVar10;
  undefined4 uVar11;
  uint in_fpscr;
  float fVar12;
  f32 a_00;
  u32 a_01;
  undefined1 auVar13 [16];
  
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
  uVar7 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar7 = uVar7 + 1;
  }
  uVar7 = (uVar7 + uVar4) - 1 & -uVar4;
  uVar5 = uVar7 & 0xffff;
  uVar4 = uVar5 >> 2;
                    /* Unresolved local var: usize clrsb@[???]
                       Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  fVar12 = 0.0;
  switch(uVar4) {
  case 0:
    goto switchD_00054024_caseD_0;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    a_00 = (f32)VectorUnsignedToFloat(*(undefined4 *)a,(byte)(in_fpscr >> 0x16) & 3);
    break;
  case 2:
    auVar13 = VectorCopyLong(*(undefined8 *)a,4,1);
    auVar13 = VectorShiftLeft(auVar13,ZEXT816(0x20) << 0x40,8,1);
    __aeabi_ul2f(auVar13._0_8_ | auVar13._8_8_);
    a_00 = extraout_r0;
    break;
  case 3:
    uVar11 = *(undefined4 *)a;
    uVar3 = *(undefined4 *)(a + 4);
    uVar6 = *(undefined4 *)(a + 8);
    uVar8 = 0;
    goto LAB_0005409c;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u128 int@[???]
                       Unresolved local var: u64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u96 int@[???] */
    uVar11 = *(undefined4 *)a;
    uVar3 = *(undefined4 *)(a + 4);
    uVar6 = *(undefined4 *)(a + 8);
    uVar8 = *(undefined4 *)(a + 0xc);
LAB_0005409c:
    auVar13._4_4_ = uVar3;
    auVar13._0_4_ = uVar11;
    auVar13._12_4_ = uVar8;
    auVar13._8_4_ = uVar6;
    a_00 = __floatuntisf((u128)auVar13);
    break;
  default:
                    /* Unresolved local var: usize clsb@[???] */
    iVar9 = 0;
    if ((uVar7 & 0xffff) != 0) {
      puVar10 = a + uVar5;
      iVar9 = 0;
      do {
        uVar4 = uVar4 - 1;
        puVar10 = puVar10 + -4;
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
        iVar9 = LZCOUNT(*(int *)puVar10) + iVar9;
        if (*(int *)puVar10 != 0) break;
      } while (uVar4 != 0);
    }
    uVar5 = uVar5 * 8 - iVar9;
    uVar4 = 0;
    if (0xc < uVar5) {
      uVar4 = uVar5 - 0xd;
    }
    uVar5 = uVar4 >> 5;
    if (uVar5 != 0) {
      iVar9 = uVar5 << 2;
      puVar10 = a;
      do {
        if (*(int *)puVar10 != 0) {
          uVar5 = 1;
          goto LAB_00054148;
        }
        iVar9 = iVar9 + -4;
        puVar10 = puVar10 + 4;
      } while (iVar9 != 0);
    }
    uVar5 = (uint)((*(uint *)(a + uVar5 * 4) & ~(-1 << (uVar4 & 0x1f))) != 0);
LAB_00054148:
    if ((uVar7 & 0xffff) == 0) {
      a = (u8 *)0x1;
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u3 bit_shift@[???] */
    uVar7 = (uint)(*(ushort *)(a + (uVar4 >> 3)) >> (uVar4 & 7));
    if (0x7fffffff < (uint)((int)(uVar4 << 0x1d) >> 0x1d)) {
                    /* Unresolved local var: u4 tail_bits@[???]
                       Unresolved local var: u13 tail_truncated@[???] */
      uVar7 = uVar7 | (uint)(byte)*(ushort *)((int)(a + (uVar4 >> 3)) + 2) <<
                      (0xd - (uVar4 + 5 & 7) & 0xff);
    }
    a_01 = VectorUnsignedToFloat(uVar7 & 0x1fff | uVar5,(byte)(in_fpscr >> 0x16) & 3);
    fVar2 = (f16)__aeabi_f2h(a_01);
    fVar2 = ldexp__func_96(uVar4,fVar2);
    return fVar2;
  }
  uVar1 = __aeabi_f2h((u32)a_00);
  fVar12 = (float)(uint)uVar1;
switchD_00054024_caseD_0:
  return (f16)fVar12;
}

