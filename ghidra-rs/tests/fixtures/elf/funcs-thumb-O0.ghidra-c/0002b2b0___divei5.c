
/* WARNING: Type propagation algorithm not settling */

void __divei5(u8 *q_p,u8 *u_p,u8 *v_p,u8 *t_p,usize bits)

{
  longlong lVar1;
  int iVar2;
  uint uVar3;
  uint extraout_r0;
  uint uVar4;
  int extraout_r1;
  int iVar5;
  int iVar6;
  int iVar7;
  u8 *puVar8;
  int iVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint *puVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  u8 *puVar22;
  bool bVar23;
  ulonglong uVar24;
  undefined1 auVar25 [16];
  undefined1 auVar26 [16];
  uint uStack_4034;
  uint auStack_4030 [2049];
  int local_202c;
  uint auStack_2028 [2049];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar13 = 1;
  }
  else {
    uVar13 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar13) {
      uVar13 = 8;
    }
  }
  uVar11 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar11 = uVar11 + 1;
  }
  uVar19 = (uVar11 + uVar13) - 1 & -uVar13;
  uVar16 = uVar19 & 0xffff;
                    /* Unresolved local var: i32 u_sign@[???]
                       Unresolved local var: i32 v_sign@[???] */
  uVar11 = (uVar16 >> 2) - 1;
  uVar13 = uVar16 >> 2;
  uVar17 = *(uint *)(u_p + uVar11 * 4);
  uVar4 = *(uint *)(v_p + uVar11 * 4);
  if ((0x7fffffff < uVar17) && ((uVar19 & 0xffff) != 0)) {
    uVar12 = 1;
    uVar3 = uVar13;
    puVar22 = t_p;
    puVar15 = (uint *)u_p;
    do {
                    /* Unresolved local var: usize limb_index@[DW_OP_breg0(r0): 0;
                       DW_OP_breg12(r12): 0; DW_OP_consts: +4; DW_OP_div; DW_OP_minus; DW_OP_consts:
                       -1; DW_OP_div; DW_OP_stack_value]
                       Unresolved local var: u32 new@[???] */
      uVar14 = *puVar15;
      *(uint *)puVar22 = ~uVar14 + uVar12;
      uVar12 = (uint)CARRY4(~uVar14,uVar12);
      uVar3 = uVar3 - 1;
      puVar22 = puVar22 + 4;
      puVar15 = puVar15 + 1;
    } while (uVar3 != 0);
  }
  if ((int)uVar4 < 0) {
    puVar22 = t_p + (uVar19 & 0xffff);
                    /* Unresolved local var: u1 ov@[???] */
    if ((uVar19 & 0xffff) == 0) {
      v_p = puVar22;
      if ((int)uVar17 < 0) {
        u_p = t_p;
      }
      goto LAB_0002b434;
    }
    uVar19 = 1;
    uVar12 = uVar16;
    uVar3 = uVar13;
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar14 = *(uint *)v_p;
      *(uint *)(t_p + uVar12) = ~uVar14 + uVar19;
      uVar19 = (uint)CARRY4(~uVar14,uVar19);
      uVar12 = uVar12 + 4;
      uVar3 = uVar3 - 1;
      v_p = (u8 *)((int)v_p + 4);
    } while (uVar3 != 0);
    if ((int)uVar17 < 0) {
      u_p = t_p;
    }
  }
  else {
    if ((int)uVar17 < 0) {
      u_p = t_p;
    }
                    /* Unresolved local var: u32[2048] vn@[DW_OP_breg13(sp): +52]
                       Unresolved local var: u32[2049] un@[???]
                       Unresolved local var: usize m@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
    puVar22 = v_p;
    if ((uVar19 & 0xffff) == 0) goto LAB_0002b434;
  }
  puVar8 = q_p;
  do {
    puVar8[0] = 0;
    puVar8[1] = 0;
    puVar8[2] = 0;
    puVar8[3] = 0;
    uVar16 = uVar16 - 4;
    v_p = puVar22;
    puVar8 = puVar8 + 4;
  } while (uVar16 != 0);
LAB_0002b434:
  iVar9 = (int)auStack_4030 + (uVar13 + 0x801) * 4;
  puVar15 = (uint *)(u_p + uVar13 * 4 + -8);
  uVar16 = uVar13;
  while( true ) {
    uVar12 = uVar16 - 1;
    uVar19 = *(uint *)(u_p + uVar12 * 4);
    if (uVar19 != 0) break;
    puVar15 = puVar15 + -1;
    iVar9 = iVar9 + 0xfffffffc;
    uVar16 = uVar12;
    if (uVar12 == 0) goto LAB_0002b4d4;
  }
  iVar10 = *(int *)(v_p + uVar11 * 4);
  uVar3 = uVar13;
  if (iVar10 == 0) {
    uVar11 = uVar13;
    do {
      uVar3 = uVar11;
      iVar10 = *(int *)(v_p + uVar3 * 4 + -8);
      uVar11 = uVar3 - 1;
    } while (iVar10 == 0);
    uVar11 = uVar3 - 2;
    uVar3 = uVar3 - 1;
  }
  if (uVar11 <= uVar12) {
    local_202c = LZCOUNT(iVar10);
    iVar10 = (0x20 - local_202c) * 0x4000000;
    uVar14 = iVar10 >> 0x1a;
    if (uVar11 != 0) {
      if ((int)uVar14 < 0) {
        uVar18 = uVar11;
        do {
                    /* Unresolved local var: bool is_shl@[???] */
          *(int *)((int)auStack_4030 + (uVar18 + 1) * 4) = *(int *)(v_p + uVar18 * 4) << local_202c;
          uVar18 = uVar18 - 1;
        } while (uVar18 != 0);
      }
      else {
        uVar18 = uVar11;
        uVar21 = *(uint *)(v_p + uVar11 * 4);
        do {
          uVar20 = *(uint *)(v_p + uVar18 * 4 + -4);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[???] */
          *(uint *)((int)auStack_4030 + (uVar18 + 1) * 4) =
               uVar20 >> (uVar14 & 0xff) | uVar21 << local_202c;
          uVar18 = uVar18 - 1;
          uVar21 = uVar20;
        } while (uVar18 != 0);
      }
    }
    iVar6 = *(int *)v_p;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg8(r8)] */
    auStack_2028[uVar12] = uVar19 >> (uVar14 & 0xff) & ~(iVar10 >> 0x1f);
                    /* Unresolved local var: bool is_shl@[???] */
    auStack_4030[1] = iVar6 << local_202c;
    if (uVar12 != 0) {
      uVar12 = 1;
      do {
        uVar18 = *puVar15;
                    /* Unresolved local var: bool is_shl@[???] */
        uVar19 = uVar19 << local_202c;
        if (uVar14 < 0x80000000) {
          uVar19 = uVar19 | uVar18 >> (uVar14 & 0xff);
        }
        *(uint *)(iVar9 + uVar12 * 0xfffffffc) = uVar19;
        uVar12 = uVar12 + 1;
        uVar19 = uVar18;
        puVar15 = puVar15 + -1;
      } while (uVar16 != uVar12);
    }
    uVar19 = *(uint *)((int)auStack_4030 + (uVar11 + 1) * 4);
    iVar9 = iVar9 + uVar3 * 0xfffffffc;
                    /* Unresolved local var: bool is_shl@[???] */
    local_202c = *(int *)u_p << local_202c;
    iVar10 = uVar16 - uVar3;
    do {
      iVar2 = uVar11 + iVar10 + 0x801;
      auVar25 = VectorCopyLong(*(undefined8 *)((int)auStack_4030 + iVar2 * 4),4,1);
      auVar26._8_8_ = DAT_0002b818;
      auVar26._0_8_ = DAT_0002b810;
      auVar26 = VectorShiftLeft(auVar25,auVar26,8,1);
      uVar24 = auVar26._0_8_ | auVar26._8_8_;
      uVar3 = (uint)uVar24;
      __aeabi_uldivmod();
      uVar16 = (uint)((ulonglong)uVar19 * (ulonglong)extraout_r0);
      uVar12 = uVar3 - uVar16;
      iVar6 = (int)(uVar24 >> 0x20) -
              (extraout_r1 * uVar19 + (int)((ulonglong)uVar19 * (ulonglong)extraout_r0 >> 0x20) +
              (uint)(uVar3 < uVar16));
      uVar16 = extraout_r0;
      iVar5 = extraout_r1;
      if (uVar11 == 0) {
        do {
          if (iVar5 == 0) break;
          bVar23 = uVar16 == 0;
          uVar16 = uVar16 - 1;
          iVar5 = iVar5 - (uint)bVar23;
          bVar23 = CARRY4(uVar12,uVar19);
          uVar12 = uVar12 + uVar19;
          iVar7 = iVar6 + (uint)bVar23;
          iVar6 = 0;
        } while (iVar7 == 0);
      }
      else {
        do {
          if ((iVar5 == 0) &&
             (lVar1 = (ulonglong)*(uint *)((int)auStack_4030 + uVar11 * 4) * (ulonglong)uVar16,
             uVar3 = (uint)((ulonglong)lVar1 >> 0x20),
             uVar3 < uVar12 || uVar12 - uVar3 < (uint)((uint)lVar1 <= (&uStack_4034)[iVar2]))) {
            iVar5 = 0;
            break;
          }
          bVar23 = uVar16 == 0;
          uVar16 = uVar16 - 1;
          iVar5 = iVar5 - (uint)bVar23;
          bVar23 = CARRY4(uVar12,uVar19);
          uVar12 = uVar12 + uVar19;
          iVar7 = iVar6 + (uint)bVar23;
          iVar6 = 0;
        } while (iVar7 == 0);
      }
      iVar7 = 0;
      uVar12 = 0;
      iVar6 = 0;
      do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
        uVar14 = *(uint *)((int)auStack_4030 + (iVar7 + 1) * 4);
        uVar21 = *(uint *)(iVar9 + iVar7 * 4);
        lVar1 = (ulonglong)uVar14 * (ulonglong)uVar16;
        uVar3 = (uint)lVar1;
        uVar14 = iVar5 * uVar14 + (int)((ulonglong)lVar1 >> 0x20);
        uVar18 = uVar12 + uVar3;
        iVar6 = iVar6 + (uint)CARRY4(uVar12,uVar3) + (uint)(uVar21 < uVar18);
        uVar3 = -iVar6;
        *(uint *)(iVar9 + iVar7 * 4) = uVar21 - uVar18;
        uVar12 = uVar14 + iVar6;
        iVar6 = -(((int)uVar3 >> 0x1f) + (uint)(uVar14 < uVar3));
        iVar7 = iVar7 + 1;
      } while (uVar11 + 1 != iVar7);
      uVar3 = *(uint *)((int)auStack_4030 + (iVar2 + 1) * 4);
      *(uint *)((int)auStack_4030 + (iVar2 + 1) * 4) = uVar3 - uVar12;
      *(uint *)(q_p + iVar10 * 4) = uVar16;
      if ((int)-(iVar6 + (uint)(uVar3 < uVar12)) < 0) {
                    /* Unresolved local var: u64 carry2@[???] */
        *(uint *)(q_p + iVar10 * 4) = uVar16 - 1;
        uVar16 = 0;
        iVar6 = 0;
        do {
                    /* Unresolved local var: u64 t2@[???] */
          uVar3 = *(uint *)(iVar9 + iVar6 * 4);
          uVar14 = *(uint *)((int)auStack_4030 + (iVar6 + 1) * 4);
          uVar12 = uVar16 + uVar3;
          *(uint *)(iVar9 + iVar6 * 4) = uVar12 + uVar14;
          uVar16 = (uint)CARRY4(uVar16,uVar3) + (uint)CARRY4(uVar12,uVar14);
          iVar6 = iVar6 + 1;
        } while (uVar11 + 1 != iVar6);
        *(uint *)((int)auStack_4030 + (iVar2 + 1) * 4) =
             *(int *)((int)auStack_4030 + (iVar2 + 1) * 4) + uVar16;
      }
                    /* Unresolved local var: u64 uu@[???]
                       Unresolved local var: u64 qhat@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: i64 carry@[???]
                       Unresolved local var: i64 t@[???] */
      iVar9 = iVar9 + 0xfffffffc;
      bVar23 = iVar10 != 0;
      iVar10 = iVar10 + -1;
    } while (bVar23);
  }
LAB_0002b4d4:
  if (0x7fffffff < (uVar4 ^ uVar17)) {
    uVar11 = 1;
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar4 = *(uint *)q_p;
      *(uint *)q_p = ~uVar4 + uVar11;
      uVar11 = (uint)CARRY4(~uVar4,uVar11);
      uVar13 = uVar13 - 1;
      q_p = (u8 *)((int)q_p + 4);
    } while (uVar13 != 0);
  }
  return;
}

