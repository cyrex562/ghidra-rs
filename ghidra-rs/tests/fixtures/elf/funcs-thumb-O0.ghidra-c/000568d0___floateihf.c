
f16 __floateihf(u8 *a,usize bits)

{
  u16 uVar1;
  f16 fVar2;
  f32 extraout_r0;
  undefined4 uVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  undefined4 uVar9;
  int iVar10;
  u8 *puVar11;
  bool bVar12;
  uint in_fpscr;
  float fVar13;
  f32 a_00;
  u32 a_01;
  undefined1 auVar14 [16];
  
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
  uVar4 = (uVar7 & 0xffff) >> 2;
                    /* Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  fVar13 = 0.0;
  switch(uVar4) {
  case 0:
    goto switchD_00056964_caseD_0;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    a_00 = (f32)VectorSignedToFloat(*(undefined4 *)a,(byte)(in_fpscr >> 0x16) & 3);
    break;
  case 2:
    auVar14 = VectorCopyLong(*(undefined8 *)a,4,1);
    auVar14 = VectorShiftLeft(auVar14,ZEXT816(0x20) << 0x40,8,1);
    __aeabi_l2f(auVar14._0_8_ | auVar14._8_8_);
    a_00 = extraout_r0;
    break;
  case 3:
    uVar9 = *(undefined4 *)a;
    uVar3 = *(undefined4 *)(a + 4);
    iVar5 = *(int *)(a + 8);
    iVar8 = iVar5 >> 0x1f;
    goto LAB_000569d4;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: i128 int@[???]
                       Unresolved local var: i64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: i96 int@[???] */
    uVar3 = *(undefined4 *)(a + 4);
    iVar5 = *(int *)(a + 8);
    iVar8 = *(int *)(a + 0xc);
    uVar9 = *(undefined4 *)a;
LAB_000569d4:
    auVar14._4_4_ = uVar3;
    auVar14._0_4_ = uVar9;
    auVar14._12_4_ = iVar8;
    auVar14._8_4_ = iVar5;
    a_00 = __floattisf((i128)auVar14);
    break;
  default:
                    /* Unresolved local var: u32 sign_bits@[???]
                       Unresolved local var: usize clsb@[???] */
    iVar8 = 0;
    if ((uVar7 & 0xffff) != 0) {
      iVar10 = uVar4 - 1;
      iVar8 = 0;
      iVar5 = iVar10;
      do {
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
        iVar8 = LZCOUNT(*(uint *)(a + iVar5 * 4) ^ *(int *)(a + iVar10 * 4) >> 0x1f) + iVar8;
        if (*(uint *)(a + iVar5 * 4) != *(int *)(a + iVar10 * 4) >> 0x1f) break;
        bVar12 = iVar5 != 0;
        iVar5 = iVar5 + -1;
      } while (bVar12);
    }
    uVar6 = ((uVar7 & 0xffff) << 3 | 1) - iVar8;
    uVar4 = 0;
    if (0xd < uVar6) {
      uVar4 = uVar6 - 0xe;
    }
    uVar6 = uVar4 >> 5;
    if (uVar6 != 0) {
      iVar8 = uVar6 << 2;
      puVar11 = a;
      do {
        if (*(int *)puVar11 != 0) {
          uVar6 = 1;
          goto LAB_00056a90;
        }
        iVar8 = iVar8 + -4;
        puVar11 = puVar11 + 4;
      } while (iVar8 != 0);
    }
    uVar6 = (uint)((*(uint *)(a + uVar6 * 4) & ~(-1 << (uVar4 & 0x1f))) != 0);
LAB_00056a90:
    if ((uVar7 & 0xffff) == 0) {
      a = (u8 *)0x1;
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u3 bit_shift@[???] */
    uVar7 = (uint)(*(ushort *)(a + (uVar4 >> 3)) >> (uVar4 & 7));
    if (2 < (uVar4 & 7)) {
                    /* Unresolved local var: u4 tail_bits@[???]
                       Unresolved local var: u14 tail_truncated@[???] */
      uVar7 = uVar7 | (uint)(byte)*(ushort *)((int)(a + (uVar4 >> 3)) + 2) <<
                      (0xe - (uVar4 + 6 & 7) & 0xff);
    }
    a_01 = VectorSignedToFloat((int)((uVar7 | uVar6) << 0x12) >> 0x12,(byte)(in_fpscr >> 0x16) & 3);
    fVar2 = (f16)__aeabi_f2h(a_01);
    fVar2 = ldexp__func_96(uVar4,fVar2);
    return fVar2;
  }
  uVar1 = __aeabi_f2h((u32)a_00);
  fVar13 = (float)(uint)uVar1;
switchD_00056964_caseD_0:
  return (f16)fVar13;
}

