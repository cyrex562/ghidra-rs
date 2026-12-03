
f16 __floatuneihf(u8 *a,usize bits)

{
  undefined1 auVar1 [16];
  u16 uVar2;
  f16 fVar3;
  f32 extraout_r0;
  float fVar4;
  undefined4 uVar5;
  uint uVar6;
  uint uVar7;
  undefined4 uVar8;
  uint uVar9;
  undefined4 uVar10;
  int iVar11;
  u8 *puVar12;
  undefined4 uVar13;
  uint in_fpscr;
  f32 a_00;
  u32 a_01;
  undefined1 auVar14 [16];
  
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
  uVar9 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar9 = uVar9 + 1;
  }
  uVar9 = (uVar9 + uVar6) - 1 & -uVar6;
  uVar7 = uVar9 & 0xffff;
  uVar6 = uVar7 >> 2;
  fVar4 = DAT_000541c0;
                    /* Unresolved local var: usize clrsb@[???]
                       Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  switch(uVar6) {
  case 0:
    goto switchD_00054024_caseD_0;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    a_00 = (f32)VectorUnsignedToFloat(*(undefined4 *)a,(byte)(in_fpscr >> 0x16) & 3);
    break;
  case 2:
    auVar14 = VectorCopyLong(*(undefined8 *)a,4,1);
    auVar1._8_8_ = DAT_000541b8;
    auVar1._0_8_ = DAT_000541b0;
    auVar14 = VectorShiftLeft(auVar14,auVar1,8,1);
    __aeabi_ul2f(auVar14._0_8_ | auVar14._8_8_);
    a_00 = extraout_r0;
    break;
  case 3:
    uVar13 = *(undefined4 *)a;
    uVar5 = *(undefined4 *)(a + 4);
    uVar8 = *(undefined4 *)(a + 8);
    uVar10 = 0;
    goto LAB_0005409c;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u128 int@[???]
                       Unresolved local var: u64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u96 int@[???] */
    uVar13 = *(undefined4 *)a;
    uVar5 = *(undefined4 *)(a + 4);
    uVar8 = *(undefined4 *)(a + 8);
    uVar10 = *(undefined4 *)(a + 0xc);
LAB_0005409c:
    auVar14._4_4_ = uVar5;
    auVar14._0_4_ = uVar13;
    auVar14._12_4_ = uVar10;
    auVar14._8_4_ = uVar8;
    a_00 = __floatuntisf((u128)auVar14);
    break;
  default:
                    /* Unresolved local var: usize clsb@[???] */
    iVar11 = 0;
    if ((uVar9 & 0xffff) != 0) {
      puVar12 = a + uVar7;
      iVar11 = 0;
      do {
        uVar6 = uVar6 - 1;
        puVar12 = puVar12 + -4;
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
        iVar11 = LZCOUNT(*(int *)puVar12) + iVar11;
        if (*(int *)puVar12 != 0) break;
      } while (uVar6 != 0);
    }
    uVar7 = uVar7 * 8 - iVar11;
    uVar6 = 0;
    if (0xc < uVar7) {
      uVar6 = uVar7 - 0xd;
    }
    uVar7 = uVar6 >> 5;
    if (uVar7 != 0) {
      iVar11 = uVar7 << 2;
      puVar12 = a;
      do {
        if (*(int *)puVar12 != 0) {
          uVar7 = 1;
          goto LAB_00054148;
        }
        iVar11 = iVar11 + -4;
        puVar12 = puVar12 + 4;
      } while (iVar11 != 0);
    }
    uVar7 = (uint)((*(uint *)(a + uVar7 * 4) & ~(-1 << (uVar6 & 0x1f))) != 0);
LAB_00054148:
    if ((uVar9 & 0xffff) == 0) {
      a = (u8 *)0x1;
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u3 bit_shift@[???] */
    uVar9 = (uint)(*(ushort *)(a + (uVar6 >> 3)) >> (uVar6 & 7));
    if (0x7fffffff < (uint)((int)(uVar6 << 0x1d) >> 0x1d)) {
                    /* Unresolved local var: u4 tail_bits@[???]
                       Unresolved local var: u13 tail_truncated@[???] */
      uVar9 = uVar9 | (uint)(byte)*(ushort *)((int)(a + (uVar6 >> 3)) + 2) <<
                      (0xd - (uVar6 + 5 & 7) & 0xff);
    }
    a_01 = VectorUnsignedToFloat(uVar9 & 0x1fff | uVar7,(byte)(in_fpscr >> 0x16) & 3);
    fVar3 = (f16)__aeabi_f2h(a_01);
    fVar3 = ldexp__func_96(uVar6,fVar3);
    return fVar3;
  }
  uVar2 = __aeabi_f2h((u32)a_00);
  fVar4 = (float)(uint)uVar2;
switchD_00054024_caseD_0:
  return (f16)fVar4;
}

