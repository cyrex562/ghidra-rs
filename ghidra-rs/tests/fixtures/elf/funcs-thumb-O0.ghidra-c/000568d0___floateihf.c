
f16 __floateihf(u8 *a,usize bits)

{
  undefined1 auVar1 [16];
  u16 uVar2;
  f16 fVar3;
  f32 extraout_r0;
  float fVar4;
  undefined4 uVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  undefined4 uVar11;
  int iVar12;
  u8 *puVar13;
  bool bVar14;
  uint in_fpscr;
  f32 a_00;
  u32 a_01;
  undefined1 auVar15 [16];
  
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
  uVar6 = (uVar9 & 0xffff) >> 2;
  fVar4 = DAT_00056b10;
                    /* Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  switch(uVar6) {
  case 0:
    goto switchD_00056964_caseD_0;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    a_00 = (f32)VectorSignedToFloat(*(undefined4 *)a,(byte)(in_fpscr >> 0x16) & 3);
    break;
  case 2:
    auVar15 = VectorCopyLong(*(undefined8 *)a,4,1);
    auVar1._8_8_ = DAT_00056b08;
    auVar1._0_8_ = DAT_00056b00;
    auVar15 = VectorShiftLeft(auVar15,auVar1,8,1);
    __aeabi_l2f(auVar15._0_8_ | auVar15._8_8_);
    a_00 = extraout_r0;
    break;
  case 3:
    uVar11 = *(undefined4 *)a;
    uVar5 = *(undefined4 *)(a + 4);
    iVar7 = *(int *)(a + 8);
    iVar10 = iVar7 >> 0x1f;
    goto LAB_000569d4;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: i128 int@[???]
                       Unresolved local var: i64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: i96 int@[???] */
    uVar5 = *(undefined4 *)(a + 4);
    iVar7 = *(int *)(a + 8);
    iVar10 = *(int *)(a + 0xc);
    uVar11 = *(undefined4 *)a;
LAB_000569d4:
    auVar15._4_4_ = uVar5;
    auVar15._0_4_ = uVar11;
    auVar15._12_4_ = iVar10;
    auVar15._8_4_ = iVar7;
    a_00 = __floattisf((i128)auVar15);
    break;
  default:
                    /* Unresolved local var: u32 sign_bits@[???]
                       Unresolved local var: usize clsb@[???] */
    iVar10 = 0;
    if ((uVar9 & 0xffff) != 0) {
      iVar12 = uVar6 - 1;
      iVar10 = 0;
      iVar7 = iVar12;
      do {
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
        iVar10 = LZCOUNT(*(uint *)(a + iVar7 * 4) ^ *(int *)(a + iVar12 * 4) >> 0x1f) + iVar10;
        if (*(uint *)(a + iVar7 * 4) != *(int *)(a + iVar12 * 4) >> 0x1f) break;
        bVar14 = iVar7 != 0;
        iVar7 = iVar7 + -1;
      } while (bVar14);
    }
    uVar8 = ((uVar9 & 0xffff) << 3 | 1) - iVar10;
    uVar6 = 0;
    if (0xd < uVar8) {
      uVar6 = uVar8 - 0xe;
    }
    uVar8 = uVar6 >> 5;
    if (uVar8 != 0) {
      iVar10 = uVar8 << 2;
      puVar13 = a;
      do {
        if (*(int *)puVar13 != 0) {
          uVar8 = 1;
          goto LAB_00056a90;
        }
        iVar10 = iVar10 + -4;
        puVar13 = puVar13 + 4;
      } while (iVar10 != 0);
    }
    uVar8 = (uint)((*(uint *)(a + uVar8 * 4) & ~(-1 << (uVar6 & 0x1f))) != 0);
LAB_00056a90:
    if ((uVar9 & 0xffff) == 0) {
      a = (u8 *)0x1;
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u3 bit_shift@[???] */
    uVar9 = (uint)(*(ushort *)(a + (uVar6 >> 3)) >> (uVar6 & 7));
    if (2 < (uVar6 & 7)) {
                    /* Unresolved local var: u4 tail_bits@[???]
                       Unresolved local var: u14 tail_truncated@[???] */
      uVar9 = uVar9 | (uint)(byte)*(ushort *)((int)(a + (uVar6 >> 3)) + 2) <<
                      (0xe - (uVar6 + 6 & 7) & 0xff);
    }
    a_01 = VectorSignedToFloat((int)((uVar9 | uVar8) << 0x12) >> 0x12,(byte)(in_fpscr >> 0x16) & 3);
    fVar3 = (f16)__aeabi_f2h(a_01);
    fVar3 = ldexp__func_96(uVar6,fVar3);
    return fVar3;
  }
  uVar2 = __aeabi_f2h((u32)a_00);
  fVar4 = (float)(uint)uVar2;
switchD_00056964_caseD_0:
  return (f16)fVar4;
}

