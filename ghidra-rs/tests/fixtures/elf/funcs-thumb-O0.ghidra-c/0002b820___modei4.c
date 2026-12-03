
/* WARNING: Type propagation algorithm not settling */

void __modei4(u8 *r_p,u8 *u_p,u8 *v_p,usize bits)

{
  longlong lVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint extraout_r0;
  uint *puVar5;
  int extraout_r1;
  int iVar6;
  uint *puVar7;
  int iVar8;
  int iVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  int iVar15;
  uint uVar16;
  uint uVar17;
  u8 *puVar18;
  uint uVar19;
  int iVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  bool bVar24;
  ulonglong uVar25;
  undefined1 auVar26 [16];
  undefined1 auVar27 [16];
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
  uVar16 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar16 = uVar16 + 1;
  }
  uVar10 = (uVar16 + uVar3) - 1 & -uVar3;
  uVar23 = uVar10 & 0xffff;
                    /* Unresolved local var: i32 v_sign@[???]
                       Unresolved local var: i32 u_sign@[???] */
  uVar16 = (uVar23 >> 2) - 1;
  uVar3 = uVar23 >> 2;
  uVar21 = *(uint *)(v_p + uVar16 * 4);
  uVar12 = *(uint *)(u_p + uVar16 * 4);
  if ((0x7fffffff < uVar12) && ((uVar10 & 0xffff) != 0)) {
    uVar17 = 1;
    uVar13 = uVar3;
    puVar5 = (uint *)u_p;
    do {
                    /* Unresolved local var: usize limb_index@[DW_OP_breg4(r4): 0; DW_OP_breg3(r3):
                       0; DW_OP_consts: +4; DW_OP_div; DW_OP_minus; DW_OP_consts: -1; DW_OP_div;
                       DW_OP_stack_value]
                       Unresolved local var: u32 new@[???] */
      uVar4 = *puVar5;
      *puVar5 = ~uVar4 + uVar17;
      uVar17 = (uint)CARRY4(~uVar4,uVar17);
      uVar13 = uVar13 - 1;
      puVar5 = puVar5 + 1;
    } while (uVar13 != 0);
  }
  if ((uVar21 < 0x80000000) || ((uVar10 & 0xffff) == 0)) {
                    /* Unresolved local var: u32[2048] vn@[DW_OP_breg13(sp): +52]
                       Unresolved local var: u32[2049] un@[???]
                       Unresolved local var: usize m@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
    if ((uVar10 & 0xffff) != 0) goto LAB_0002b958;
  }
  else {
    uVar10 = 1;
    uVar21 = uVar3;
    puVar5 = (uint *)v_p;
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar17 = *puVar5;
      *puVar5 = ~uVar17 + uVar10;
      uVar10 = (uint)CARRY4(~uVar17,uVar10);
      uVar21 = uVar21 - 1;
      puVar5 = puVar5 + 1;
    } while (uVar21 != 0);
LAB_0002b958:
    uVar10 = uVar23;
    puVar18 = r_p;
    do {
      puVar18[0] = 0;
      puVar18[1] = 0;
      puVar18[2] = 0;
      puVar18[3] = 0;
      uVar10 = uVar10 - 4;
      puVar18 = puVar18 + 4;
    } while (uVar10 != 0);
  }
  uVar10 = *(uint *)(u_p + uVar16 * 4);
  if (uVar10 == 0) {
    uVar21 = uVar3;
    do {
      uVar17 = uVar21;
      if (uVar17 - 1 == 0) goto LAB_0002bcf4;
      uVar10 = *(uint *)(u_p + uVar17 * 4 + -8);
      uVar21 = uVar17 - 1;
    } while (uVar10 == 0);
    uVar17 = uVar17 - 2;
    iVar14 = *(int *)(v_p + uVar16 * 4);
    if (iVar14 != 0) goto LAB_0002b98c;
LAB_0002b9e8:
    uVar21 = uVar3;
    do {
      uVar16 = uVar21;
      iVar14 = *(int *)(v_p + uVar16 * 4 + -8);
      uVar21 = uVar16 - 1;
    } while (iVar14 == 0);
    uVar16 = uVar16 - 2;
    if (uVar16 <= uVar17) {
LAB_0002ba0c:
      iVar15 = LZCOUNT(iVar14);
      iVar14 = (0x20 - iVar15) * 0x4000000;
      uVar21 = iVar14 >> 0x1a;
      if (uVar16 != 0) {
        uVar23 = *(uint *)(v_p + uVar16 * 4);
        uVar13 = uVar16;
        do {
          uVar4 = *(uint *)(v_p + uVar13 * 4 + -4);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg6(r6): 0;
                       DW_OP_stack_value] */
          uVar23 = uVar23 << iVar15;
          if (uVar21 < 0x80000000) {
            uVar23 = uVar23 | uVar4 >> (uVar21 & 0xff);
          }
          auStack_4030[uVar13 + 1] = uVar23;
          uVar13 = uVar13 - 1;
          uVar23 = uVar4;
        } while (uVar13 != 0);
      }
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[???] */
      iVar8 = *(int *)v_p;
      *(uint *)((int)local_202c + (uVar17 + 1) * 4) = uVar10 >> (uVar21 & 0xff) & ~(iVar14 >> 0x1f);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg6(r6): 0;
                       DW_OP_stack_value] */
      auStack_4030[1] = iVar8 << iVar15;
      if (uVar17 != 0) {
        uVar23 = uVar17;
        do {
          uVar13 = *(uint *)(u_p + uVar23 * 4 + -4);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg6(r6): 0;
                       DW_OP_stack_value] */
          uVar10 = uVar10 << iVar15;
          if (uVar21 < 0x80000000) {
            uVar10 = uVar10 | uVar13 >> (uVar21 & 0xff);
          }
          *(uint *)((int)local_202c + uVar23 * 4) = uVar10;
          uVar23 = uVar23 - 1;
          uVar10 = uVar13;
        } while (uVar23 != 0);
      }
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg13(sp): 0;
                       DW_OP_deref_size: 4; DW_OP_stack_value] */
      iVar8 = uVar16 + 1;
      local_202c[0] = *(int *)u_p << iVar15;
      uVar10 = auStack_4030[uVar16 + 1];
      iVar20 = (int)local_202c + (uVar17 - uVar16) * 4;
      iVar14 = uVar17 - uVar16;
      do {
        iVar2 = uVar16 + iVar14;
        auVar26 = VectorCopyLong(*(undefined8 *)((int)local_202c + iVar2 * 4),4,1);
        auVar27._8_8_ = DAT_0002bd38;
        auVar27._0_8_ = DAT_0002bd30;
        auVar27 = VectorShiftLeft(auVar26,auVar27,8,1);
        uVar25 = auVar27._0_8_ | auVar27._8_8_;
        uVar13 = (uint)uVar25;
        __aeabi_uldivmod();
        uVar23 = (uint)((ulonglong)uVar10 * (ulonglong)extraout_r0);
        uVar17 = uVar13 - uVar23;
        iVar11 = (int)(uVar25 >> 0x20) -
                 (extraout_r1 * uVar10 + (int)((ulonglong)uVar10 * (ulonglong)extraout_r0 >> 0x20) +
                 (uint)(uVar13 < uVar23));
        uVar23 = extraout_r0;
        iVar6 = extraout_r1;
        if (uVar16 == 0) {
          do {
            if (iVar6 == 0) break;
            bVar24 = uVar23 == 0;
            uVar23 = uVar23 - 1;
            iVar6 = iVar6 - (uint)bVar24;
            bVar24 = CARRY4(uVar17,uVar10);
            uVar17 = uVar17 + uVar10;
            iVar9 = iVar11 + (uint)bVar24;
            iVar11 = 0;
          } while (iVar9 == 0);
        }
        else {
          do {
            if ((iVar6 == 0) &&
               (uVar13 = (uint)((ulonglong)auStack_4030[uVar16] * (ulonglong)uVar23 >> 0x20),
               uVar13 < uVar17 ||
               uVar17 - uVar13 <
               (uint)((uint)((ulonglong)auStack_4030[uVar16] * (ulonglong)uVar23) <=
                     (&uStack_2030)[iVar2]))) {
              iVar6 = 0;
              break;
            }
            bVar24 = uVar23 == 0;
            uVar23 = uVar23 - 1;
            iVar6 = iVar6 - (uint)bVar24;
            bVar24 = CARRY4(uVar17,uVar10);
            uVar17 = uVar17 + uVar10;
            iVar9 = iVar11 + (uint)bVar24;
            iVar11 = 0;
          } while (iVar9 == 0);
        }
        iVar9 = 0;
        uVar17 = 0;
        iVar11 = 0;
        do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
          uVar22 = *(uint *)(iVar20 + iVar9 * 4);
          lVar1 = (ulonglong)auStack_4030[iVar9 + 1] * (ulonglong)uVar23;
          uVar13 = (uint)lVar1;
          uVar4 = iVar6 * auStack_4030[iVar9 + 1] + (int)((ulonglong)lVar1 >> 0x20);
          uVar19 = uVar17 + uVar13;
          iVar11 = iVar11 + (uint)CARRY4(uVar17,uVar13) + (uint)(uVar22 < uVar19);
          uVar13 = -iVar11;
          *(uint *)(iVar20 + iVar9 * 4) = uVar22 - uVar19;
          uVar17 = uVar4 + iVar11;
          iVar11 = -(((int)uVar13 >> 0x1f) + (uint)(uVar4 < uVar13));
          iVar9 = iVar9 + 1;
        } while (iVar8 != iVar9);
        uVar23 = *(uint *)((int)local_202c + (iVar2 + 1) * 4);
        *(uint *)((int)local_202c + (iVar2 + 1) * 4) = uVar23 - uVar17;
        if (0x7fffffff < -(iVar11 + (uint)(uVar23 < uVar17))) {
          uVar23 = 0;
          iVar11 = 0;
          do {
                    /* Unresolved local var: u64 carry2@[???]
                       Unresolved local var: u64 t2@[???] */
            uVar13 = *(uint *)(iVar20 + iVar11 * 4);
            uVar4 = auStack_4030[iVar11 + 1];
            uVar17 = uVar23 + uVar13;
            *(uint *)(iVar20 + iVar11 * 4) = uVar17 + uVar4;
            uVar23 = (uint)CARRY4(uVar23,uVar13) + (uint)CARRY4(uVar17,uVar4);
            iVar11 = iVar11 + 1;
          } while (iVar8 != iVar11);
          *(uint *)((int)local_202c + (iVar2 + 1) * 4) =
               *(int *)((int)local_202c + (iVar2 + 1) * 4) + uVar23;
        }
                    /* Unresolved local var: u64 uu@[???]
                       Unresolved local var: u64 qhat@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: i64 carry@[???]
                       Unresolved local var: i64 t@[???] */
        iVar20 = iVar20 + 0xfffffffc;
        bVar24 = iVar14 != 0;
        iVar14 = iVar14 + -1;
      } while (bVar24);
      puVar5 = (uint *)((int)local_202c + 4);
      puVar7 = (uint *)r_p;
      do {
        uVar10 = *puVar5;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg6(r6): 0;
                       DW_OP_stack_value] */
        local_202c[0] = local_202c[0] >> iVar15;
        if (uVar21 < 0x80000000) {
          local_202c[0] = local_202c[0] | uVar10 << (uVar21 & 0xff);
        }
        *puVar7 = local_202c[0];
        iVar8 = iVar8 + -1;
        puVar5 = puVar5 + 1;
        puVar7 = puVar7 + 1;
        local_202c[0] = uVar10;
      } while (iVar8 != 0);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg6(r6): 0;
                       DW_OP_stack_value] */
      *(uint *)(r_p + uVar16 * 4) = *(uint *)((int)local_202c + uVar16 * 4) >> iVar15;
      goto LAB_0002bcf4;
    }
  }
  else {
    iVar14 = *(int *)(v_p + uVar16 * 4);
    uVar17 = uVar16;
    if (iVar14 == 0) goto LAB_0002b9e8;
LAB_0002b98c:
    if (uVar16 <= uVar17) goto LAB_0002ba0c;
  }
  if (uVar23 != 0) {
    uVar16 = 0;
    do {
      r_p[uVar16] = u_p[uVar16];
      uVar16 = uVar16 + 1;
    } while (uVar16 < uVar23);
  }
LAB_0002bcf4:
  if (0x7fffffff < uVar12) {
    uVar16 = 1;
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar10 = *(uint *)r_p;
      *(uint *)r_p = ~uVar10 + uVar16;
      uVar16 = (uint)CARRY4(~uVar10,uVar16);
      uVar3 = uVar3 - 1;
      r_p = (u8 *)((int)r_p + 4);
    } while (uVar3 != 0);
  }
  return;
}

