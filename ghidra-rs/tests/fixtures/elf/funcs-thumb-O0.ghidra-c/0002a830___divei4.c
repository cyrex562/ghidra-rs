
/* WARNING: Type propagation algorithm not settling */

void __divei4(u8 *q_p,u8 *u_p,u8 *v_p,usize bits)

{
  longlong lVar1;
  int iVar2;
  uint uVar3;
  uint extraout_r0;
  int extraout_r1;
  int iVar4;
  int iVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint *puVar13;
  uint uVar14;
  u8 *puVar15;
  int iVar16;
  uint uVar17;
  int iVar18;
  uint uVar19;
  uint uVar20;
  bool bVar21;
  ulonglong uVar22;
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  uint auStack_4030 [2048];
  uint uStack_2030;
  uint local_202c [2050];
  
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
  uVar14 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar14 = uVar14 + 1;
  }
  uVar19 = (uVar14 + uVar3) - 1 & -uVar3;
  uVar14 = uVar19 & 0xffff;
                    /* Unresolved local var: i32 v_sign@[???]
                       Unresolved local var: i32 u_sign@[???] */
  uVar9 = (uVar14 >> 2) - 1;
  uVar3 = uVar14 >> 2;
  uVar17 = *(uint *)(v_p + uVar9 * 4);
  uVar7 = *(uint *)(u_p + uVar9 * 4);
  if ((0x7fffffff < uVar7) && ((uVar19 & 0xffff) != 0)) {
    uVar10 = 1;
    uVar12 = uVar3;
    puVar13 = (uint *)u_p;
    do {
                    /* Unresolved local var: usize limb_index@[DW_OP_breg5(r5): 0;
                       DW_OP_breg12(r12): 0; DW_OP_consts: +4; DW_OP_div; DW_OP_minus; DW_OP_consts:
                       -1; DW_OP_div; DW_OP_stack_value]
                       Unresolved local var: u32 new@[???] */
      uVar8 = *puVar13;
      *puVar13 = ~uVar8 + uVar10;
      uVar10 = (uint)CARRY4(~uVar8,uVar10);
      uVar12 = uVar12 - 1;
      puVar13 = puVar13 + 1;
    } while (uVar12 != 0);
  }
  if ((uVar17 < 0x80000000) || ((uVar19 & 0xffff) == 0)) {
                    /* Unresolved local var: u32[2048] vn@[DW_OP_breg13(sp): +52]
                       Unresolved local var: u32[2049] un@[???]
                       Unresolved local var: usize m@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
    if ((uVar19 & 0xffff) != 0) goto LAB_0002a968;
  }
  else {
    uVar19 = 1;
    uVar10 = uVar3;
    puVar13 = (uint *)v_p;
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar12 = *puVar13;
      *puVar13 = ~uVar12 + uVar19;
      uVar19 = (uint)CARRY4(~uVar12,uVar19);
      uVar10 = uVar10 - 1;
      puVar13 = puVar13 + 1;
    } while (uVar10 != 0);
LAB_0002a968:
    puVar15 = q_p;
    do {
      puVar15[0] = 0;
      puVar15[1] = 0;
      puVar15[2] = 0;
      puVar15[3] = 0;
      uVar14 = uVar14 - 4;
      puVar15 = puVar15 + 4;
    } while (uVar14 != 0);
  }
  uVar14 = *(uint *)(u_p + uVar9 * 4);
  if (uVar14 == 0) {
    uVar19 = uVar3;
    do {
      uVar10 = uVar19;
      if (uVar10 - 1 == 0) goto LAB_0002aa08;
      uVar14 = *(uint *)(u_p + uVar10 * 4 + -8);
      uVar19 = uVar10 - 1;
    } while (uVar14 == 0);
    uVar10 = uVar10 - 2;
    iVar16 = *(int *)(v_p + uVar9 * 4);
    if (iVar16 == 0) goto LAB_0002a9e4;
LAB_0002a9a4:
    if (uVar10 < uVar9) goto LAB_0002aa08;
  }
  else {
    iVar16 = *(int *)(v_p + uVar9 * 4);
    uVar10 = uVar9;
    if (iVar16 != 0) goto LAB_0002a9a4;
LAB_0002a9e4:
    uVar19 = uVar3;
    do {
      uVar9 = uVar19;
      iVar16 = *(int *)(v_p + uVar9 * 4 + -8);
      uVar19 = uVar9 - 1;
    } while (iVar16 == 0);
    uVar9 = uVar9 - 2;
    if (uVar10 < uVar9) goto LAB_0002aa08;
  }
  iVar18 = LZCOUNT(iVar16);
  iVar16 = (0x20 - iVar18) * 0x4000000;
  uVar19 = iVar16 >> 0x1a;
  if (uVar9 != 0) {
    uVar12 = uVar9;
    if ((int)uVar19 < 0) {
      do {
                    /* Unresolved local var: bool is_shl@[???] */
        auStack_4030[uVar12 + 1] = *(int *)(v_p + uVar12 * 4) << iVar18;
        uVar12 = uVar12 - 1;
      } while (uVar12 != 0);
    }
    else {
      uVar12 = *(uint *)(v_p + uVar9 * 4);
      uVar8 = uVar9;
      do {
        uVar11 = *(uint *)(v_p + uVar8 * 4 + -4);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg6(r6)] */
        auStack_4030[uVar8 + 1] = uVar11 >> (uVar19 & 0xff) | uVar12 << iVar18;
        uVar8 = uVar8 - 1;
        uVar12 = uVar11;
      } while (uVar8 != 0);
    }
  }
  iVar5 = *(int *)v_p;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg6(r6)] */
  *(uint *)((int)local_202c + (uVar10 + 1) * 4) = uVar14 >> (uVar19 & 0xff) & ~(iVar16 >> 0x1f);
                    /* Unresolved local var: bool is_shl@[???] */
  auStack_4030[1] = iVar5 << iVar18;
  if (uVar10 != 0) {
    uVar12 = uVar10;
    do {
      uVar8 = *(uint *)(u_p + uVar12 * 4 + -4);
                    /* Unresolved local var: bool is_shl@[???] */
      uVar14 = uVar14 << iVar18;
      if (uVar19 < 0x80000000) {
        uVar14 = uVar14 | uVar8 >> (uVar19 & 0xff);
      }
      *(uint *)((int)local_202c + uVar12 * 4) = uVar14;
      uVar12 = uVar12 - 1;
      uVar14 = uVar8;
    } while (uVar12 != 0);
  }
  local_202c[0] = *(int *)u_p << iVar18;
  uVar14 = auStack_4030[uVar9 + 1];
  iVar18 = (int)local_202c + (uVar10 - uVar9) * 4;
  iVar16 = uVar10 - uVar9;
  do {
    iVar2 = uVar9 + iVar16;
    auVar23 = VectorCopyLong(*(undefined8 *)((int)local_202c + iVar2 * 4),4,1);
    auVar24._8_8_ = DAT_0002ad08;
    auVar24._0_8_ = DAT_0002ad00;
    auVar24 = VectorShiftLeft(auVar23,auVar24,8,1);
    uVar22 = auVar24._0_8_ | auVar24._8_8_;
    uVar12 = (uint)uVar22;
    __aeabi_uldivmod();
    uVar19 = (uint)((ulonglong)uVar14 * (ulonglong)extraout_r0);
    uVar10 = uVar12 - uVar19;
    iVar5 = (int)(uVar22 >> 0x20) -
            (extraout_r1 * uVar14 + (int)((ulonglong)uVar14 * (ulonglong)extraout_r0 >> 0x20) +
            (uint)(uVar12 < uVar19));
    uVar19 = extraout_r0;
    iVar4 = extraout_r1;
    if (uVar9 == 0) {
      do {
        if (iVar4 == 0) break;
        bVar21 = uVar19 == 0;
        uVar19 = uVar19 - 1;
        iVar4 = iVar4 - (uint)bVar21;
        bVar21 = CARRY4(uVar10,uVar14);
        uVar10 = uVar10 + uVar14;
        iVar6 = iVar5 + (uint)bVar21;
        iVar5 = 0;
      } while (iVar6 == 0);
    }
    else {
      do {
        if ((iVar4 == 0) &&
           (uVar12 = (uint)((ulonglong)auStack_4030[uVar9] * (ulonglong)uVar19 >> 0x20),
           uVar12 < uVar10 ||
           uVar10 - uVar12 <
           (uint)((uint)((ulonglong)auStack_4030[uVar9] * (ulonglong)uVar19) <=
                 (&uStack_2030)[iVar2]))) {
          iVar4 = 0;
          break;
        }
        bVar21 = uVar19 == 0;
        uVar19 = uVar19 - 1;
        iVar4 = iVar4 - (uint)bVar21;
        bVar21 = CARRY4(uVar10,uVar14);
        uVar10 = uVar10 + uVar14;
        iVar6 = iVar5 + (uint)bVar21;
        iVar5 = 0;
      } while (iVar6 == 0);
    }
    iVar6 = 0;
    uVar10 = 0;
    iVar5 = 0;
    do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
      uVar20 = *(uint *)(iVar18 + iVar6 * 4);
      lVar1 = (ulonglong)auStack_4030[iVar6 + 1] * (ulonglong)uVar19;
      uVar12 = (uint)lVar1;
      uVar8 = iVar4 * auStack_4030[iVar6 + 1] + (int)((ulonglong)lVar1 >> 0x20);
      uVar11 = uVar10 + uVar12;
      iVar5 = iVar5 + (uint)CARRY4(uVar10,uVar12) + (uint)(uVar20 < uVar11);
      uVar12 = -iVar5;
      *(uint *)(iVar18 + iVar6 * 4) = uVar20 - uVar11;
      uVar10 = uVar8 + iVar5;
      iVar5 = -(((int)uVar12 >> 0x1f) + (uint)(uVar8 < uVar12));
      iVar6 = iVar6 + 1;
    } while (uVar9 + 1 != iVar6);
    uVar12 = *(uint *)((int)local_202c + (iVar2 + 1) * 4);
    *(uint *)((int)local_202c + (iVar2 + 1) * 4) = uVar12 - uVar10;
    *(uint *)(q_p + iVar16 * 4) = uVar19;
    if ((int)-(iVar5 + (uint)(uVar12 < uVar10)) < 0) {
                    /* Unresolved local var: u64 carry2@[???] */
      *(uint *)(q_p + iVar16 * 4) = uVar19 - 1;
      uVar19 = 0;
      iVar5 = 0;
      do {
                    /* Unresolved local var: u64 t2@[???] */
        uVar12 = *(uint *)(iVar18 + iVar5 * 4);
        uVar8 = auStack_4030[iVar5 + 1];
        uVar10 = uVar19 + uVar12;
        *(uint *)(iVar18 + iVar5 * 4) = uVar10 + uVar8;
        uVar19 = (uint)CARRY4(uVar19,uVar12) + (uint)CARRY4(uVar10,uVar8);
        iVar5 = iVar5 + 1;
      } while (uVar9 + 1 != iVar5);
      *(uint *)((int)local_202c + (iVar2 + 1) * 4) =
           *(int *)((int)local_202c + (iVar2 + 1) * 4) + uVar19;
    }
                    /* Unresolved local var: u64 uu@[???]
                       Unresolved local var: u64 qhat@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: i64 carry@[???]
                       Unresolved local var: i64 t@[???] */
    iVar18 = iVar18 + 0xfffffffc;
    bVar21 = iVar16 != 0;
    iVar16 = iVar16 + -1;
  } while (bVar21);
LAB_0002aa08:
  if (0x7fffffff < (uVar17 ^ uVar7)) {
    uVar14 = 1;
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar9 = *(uint *)q_p;
      *(uint *)q_p = ~uVar9 + uVar14;
      uVar14 = (uint)CARRY4(~uVar9,uVar14);
      uVar3 = uVar3 - 1;
      q_p = (u8 *)((int)q_p + 4);
    } while (uVar3 != 0);
  }
  return;
}

