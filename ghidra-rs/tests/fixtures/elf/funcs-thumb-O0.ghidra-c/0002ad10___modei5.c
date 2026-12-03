
/* WARNING: Type propagation algorithm not settling */

void __modei5(u8 *r_p,u8 *u_p,u8 *v_p,u8 *t_p,usize bits)

{
  longlong lVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint extraout_r0;
  int extraout_r1;
  int iVar5;
  uint *puVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  uint uVar10;
  int iVar11;
  int iVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  u8 *puVar18;
  uint *puVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  int iVar23;
  u8 *puVar24;
  bool bVar25;
  ulonglong uVar26;
  undefined1 auVar27 [16];
  undefined1 auVar28 [16];
  uint uStack_4034;
  uint auStack_4030 [2049];
  uint local_202c;
  uint auStack_2028 [2049];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar16 = 1;
  }
  else {
    uVar16 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar16) {
      uVar16 = 8;
    }
  }
  uVar14 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar14 = uVar14 + 1;
  }
  uVar20 = (uVar14 + uVar16) - 1 & -uVar16;
  uVar21 = uVar20 & 0xffff;
                    /* Unresolved local var: i32 v_sign@[???]
                       Unresolved local var: i32 u_sign@[???] */
  uVar14 = (uVar21 >> 2) - 1;
  iVar23 = *(int *)(v_p + uVar14 * 4);
  uVar10 = *(uint *)(u_p + uVar14 * 4);
  uVar16 = uVar21 >> 2;
  if ((0x7fffffff < uVar10) && ((uVar20 & 0xffff) != 0)) {
    uVar3 = 1;
    puVar24 = t_p;
    puVar19 = (uint *)u_p;
    uVar17 = uVar16;
    do {
                    /* Unresolved local var: usize limb_index@[DW_OP_breg7(r7): 0; DW_OP_breg8(r8):
                       0; DW_OP_consts: +4; DW_OP_div; DW_OP_minus; DW_OP_consts: -1; DW_OP_div;
                       DW_OP_stack_value]
                       Unresolved local var: u32 new@[???] */
      uVar15 = *puVar19;
      *(uint *)puVar24 = ~uVar15 + uVar3;
      uVar3 = (uint)CARRY4(~uVar15,uVar3);
      uVar17 = uVar17 - 1;
      puVar24 = puVar24 + 4;
      puVar19 = puVar19 + 1;
    } while (uVar17 != 0);
  }
  if (iVar23 < 0) {
    puVar24 = t_p + (uVar20 & 0xffff);
                    /* Unresolved local var: u1 ov@[???] */
    if ((uVar20 & 0xffff) == 0) {
      v_p = puVar24;
      if ((int)uVar10 < 0) {
        u_p = t_p;
      }
      goto LAB_0002aea0;
    }
    uVar20 = 1;
    uVar3 = uVar16;
    uVar17 = uVar21;
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar15 = *(uint *)v_p;
      *(uint *)(t_p + uVar17) = ~uVar15 + uVar20;
      uVar20 = (uint)CARRY4(~uVar15,uVar20);
      uVar17 = uVar17 + 4;
      uVar3 = uVar3 - 1;
      v_p = (u8 *)((int)v_p + 4);
    } while (uVar3 != 0);
    if ((int)uVar10 < 0) {
      u_p = t_p;
    }
  }
  else {
    if ((int)uVar10 < 0) {
      u_p = t_p;
    }
                    /* Unresolved local var: u32[2048] vn@[DW_OP_breg13(sp): +52]
                       Unresolved local var: u32[2049] un@[???]
                       Unresolved local var: usize m@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
    puVar24 = v_p;
    if ((uVar20 & 0xffff) == 0) goto LAB_0002aea0;
  }
  uVar20 = uVar21;
  puVar18 = r_p;
  do {
    puVar18[0] = 0;
    puVar18[1] = 0;
    puVar18[2] = 0;
    puVar18[3] = 0;
    uVar20 = uVar20 - 4;
    v_p = puVar24;
    puVar18 = puVar18 + 4;
  } while (uVar20 != 0);
LAB_0002aea0:
  iVar23 = (int)auStack_4030 + (uVar16 + 0x801) * 4;
  puVar19 = (uint *)(u_p + uVar16 * 4 + -8);
  uVar20 = uVar16;
  while( true ) {
    uVar17 = uVar20 - 1;
    uVar3 = *(uint *)(u_p + uVar17 * 4);
    if (uVar3 != 0) break;
    puVar19 = puVar19 + -1;
    iVar23 = iVar23 + 0xfffffffc;
    uVar20 = uVar17;
    if (uVar17 == 0) goto LAB_0002af14;
  }
  iVar11 = *(int *)(v_p + uVar14 * 4);
  uVar15 = uVar16;
  if (iVar11 == 0) {
    uVar14 = uVar16;
    do {
      uVar15 = uVar14;
      iVar11 = *(int *)(v_p + uVar15 * 4 + -8);
      uVar14 = uVar15 - 1;
    } while (iVar11 == 0);
    uVar14 = uVar15 - 2;
    uVar15 = uVar15 - 1;
  }
  if (uVar17 < uVar14) {
    if (uVar21 != 0) {
      uVar14 = 0;
      do {
        r_p[uVar14] = u_p[uVar14];
        uVar14 = uVar14 + 1;
      } while (uVar14 < uVar21);
    }
LAB_0002af14:
    if (-1 < (int)uVar10) {
      return;
    }
  }
  else {
    iVar12 = LZCOUNT(iVar11);
    iVar11 = (0x20 - iVar12) * 0x4000000;
    uVar21 = iVar11 >> 0x1a;
    if (uVar14 != 0) {
      uVar13 = uVar14;
      uVar4 = *(uint *)(v_p + uVar14 * 4);
      do {
        uVar22 = *(uint *)(v_p + uVar13 * 4 + -4);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[???] */
        uVar4 = uVar4 << iVar12;
        if (uVar21 < 0x80000000) {
          uVar4 = uVar4 | uVar22 >> (uVar21 & 0xff);
        }
        *(uint *)((int)auStack_4030 + (uVar13 + 1) * 4) = uVar4;
        uVar13 = uVar13 - 1;
        uVar4 = uVar22;
      } while (uVar13 != 0);
    }
    iVar7 = *(int *)v_p;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg13(sp): +4] */
    auStack_2028[uVar17] = uVar3 >> (uVar21 & 0xff) & ~(iVar11 >> 0x1f);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg13(sp): +20;
                       DW_OP_deref_size: 4; DW_OP_stack_value] */
    auStack_4030[1] = iVar7 << iVar12;
    if (uVar17 != 0) {
      uVar17 = 1;
      do {
        uVar4 = *puVar19;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg13(sp): +20;
                       DW_OP_deref_size: 4; DW_OP_stack_value] */
        uVar3 = uVar3 << iVar12;
        if (uVar21 < 0x80000000) {
          uVar3 = uVar3 | uVar4 >> (uVar21 & 0xff);
        }
        *(uint *)(iVar23 + uVar17 * 0xfffffffc) = uVar3;
        uVar17 = uVar17 + 1;
        uVar3 = uVar4;
        puVar19 = puVar19 + -1;
      } while (uVar20 != uVar17);
    }
    iVar23 = iVar23 + uVar15 * 0xfffffffc;
    uVar3 = *(uint *)((int)auStack_4030 + (uVar14 + 1) * 4);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg13(sp): +20;
                       DW_OP_deref_size: 4; DW_OP_stack_value] */
    local_202c = *(int *)u_p << iVar12;
    iVar7 = uVar14 + 1;
    iVar11 = uVar20 - uVar15;
    do {
      iVar2 = uVar14 + iVar11 + 0x801;
      auVar27 = VectorCopyLong(*(undefined8 *)((int)auStack_4030 + iVar2 * 4),4,1);
      auVar28._8_8_ = DAT_0002b2a8;
      auVar28._0_8_ = DAT_0002b2a0;
      auVar28 = VectorShiftLeft(auVar27,auVar28,8,1);
      uVar26 = auVar28._0_8_ | auVar28._8_8_;
      uVar15 = (uint)uVar26;
      __aeabi_uldivmod();
      uVar20 = (uint)((ulonglong)uVar3 * (ulonglong)extraout_r0);
      uVar17 = uVar15 - uVar20;
      iVar9 = (int)(uVar26 >> 0x20) -
              (extraout_r1 * uVar3 + (int)((ulonglong)uVar3 * (ulonglong)extraout_r0 >> 0x20) +
              (uint)(uVar15 < uVar20));
      uVar20 = extraout_r0;
      iVar5 = extraout_r1;
      if (uVar14 == 0) {
        do {
          if (iVar5 == 0) break;
          bVar25 = uVar20 == 0;
          uVar20 = uVar20 - 1;
          iVar5 = iVar5 - (uint)bVar25;
          bVar25 = CARRY4(uVar17,uVar3);
          uVar17 = uVar17 + uVar3;
          iVar8 = iVar9 + (uint)bVar25;
          iVar9 = 0;
        } while (iVar8 == 0);
      }
      else {
        do {
          if ((iVar5 == 0) &&
             (lVar1 = (ulonglong)*(uint *)((int)auStack_4030 + uVar14 * 4) * (ulonglong)uVar20,
             uVar15 = (uint)((ulonglong)lVar1 >> 0x20),
             uVar15 < uVar17 || uVar17 - uVar15 < (uint)((uint)lVar1 <= (&uStack_4034)[iVar2]))) {
            iVar5 = 0;
            break;
          }
          bVar25 = uVar20 == 0;
          uVar20 = uVar20 - 1;
          iVar5 = iVar5 - (uint)bVar25;
          bVar25 = CARRY4(uVar17,uVar3);
          uVar17 = uVar17 + uVar3;
          iVar8 = iVar9 + (uint)bVar25;
          iVar9 = 0;
        } while (iVar8 == 0);
      }
      iVar8 = 0;
      uVar17 = 0;
      iVar9 = 0;
      do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
        uVar4 = *(uint *)((int)auStack_4030 + (iVar8 + 1) * 4);
        uVar22 = *(uint *)(iVar23 + iVar8 * 4);
        lVar1 = (ulonglong)uVar4 * (ulonglong)uVar20;
        uVar15 = (uint)lVar1;
        uVar4 = iVar5 * uVar4 + (int)((ulonglong)lVar1 >> 0x20);
        uVar13 = uVar17 + uVar15;
        iVar9 = iVar9 + (uint)CARRY4(uVar17,uVar15) + (uint)(uVar22 < uVar13);
        uVar15 = -iVar9;
        *(uint *)(iVar23 + iVar8 * 4) = uVar22 - uVar13;
        uVar17 = uVar4 + iVar9;
        iVar9 = -(((int)uVar15 >> 0x1f) + (uint)(uVar4 < uVar15));
        iVar8 = iVar8 + 1;
      } while (iVar7 != iVar8);
      uVar20 = *(uint *)((int)auStack_4030 + (iVar2 + 1) * 4);
      *(uint *)((int)auStack_4030 + (iVar2 + 1) * 4) = uVar20 - uVar17;
      if (0x7fffffff < -(iVar9 + (uint)(uVar20 < uVar17))) {
        uVar20 = 0;
        iVar9 = 0;
        do {
                    /* Unresolved local var: u64 carry2@[???]
                       Unresolved local var: u64 t2@[???] */
          uVar15 = *(uint *)(iVar23 + iVar9 * 4);
          uVar4 = *(uint *)((int)auStack_4030 + (iVar9 + 1) * 4);
          uVar17 = uVar20 + uVar15;
          *(uint *)(iVar23 + iVar9 * 4) = uVar17 + uVar4;
          uVar20 = (uint)CARRY4(uVar20,uVar15) + (uint)CARRY4(uVar17,uVar4);
          iVar9 = iVar9 + 1;
        } while (iVar7 != iVar9);
        *(uint *)((int)auStack_4030 + (iVar2 + 1) * 4) =
             *(int *)((int)auStack_4030 + (iVar2 + 1) * 4) + uVar20;
      }
                    /* Unresolved local var: u64 uu@[???]
                       Unresolved local var: u64 qhat@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: i64 carry@[???]
                       Unresolved local var: i64 t@[???] */
      iVar23 = iVar23 + 0xfffffffc;
      bVar25 = iVar11 != 0;
      iVar11 = iVar11 + -1;
    } while (bVar25);
    puVar19 = auStack_2028;
    puVar6 = (uint *)r_p;
    do {
      uVar20 = *puVar19;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg7(r7): 0;
                       DW_OP_stack_value] */
      local_202c = local_202c >> iVar12;
      if (uVar21 < 0x80000000) {
        local_202c = local_202c | uVar20 << (uVar21 & 0xff);
      }
      *puVar6 = local_202c;
      iVar7 = iVar7 + -1;
      puVar19 = puVar19 + 1;
      puVar6 = puVar6 + 1;
      local_202c = uVar20;
    } while (iVar7 != 0);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg7(r7): 0;
                       DW_OP_stack_value] */
    *(uint *)(r_p + uVar14 * 4) = *(uint *)((int)auStack_4030 + (uVar14 + 0x801) * 4) >> iVar12;
    if (uVar10 < 0x80000000) {
      return;
    }
  }
  uVar14 = 1;
  do {
                    /* Unresolved local var: u32 new@[???] */
    uVar10 = *(uint *)r_p;
    *(uint *)r_p = ~uVar10 + uVar14;
    uVar14 = (uint)CARRY4(~uVar10,uVar14);
    uVar16 = uVar16 - 1;
    r_p = (u8 *)((int)r_p + 4);
  } while (uVar16 != 0);
  return;
}

