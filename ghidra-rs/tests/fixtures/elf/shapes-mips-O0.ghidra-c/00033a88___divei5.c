
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void __divei5(u8 *q_p,u8 *u_p,u8 *v_p,u8 *t_p,usize bits)

{
  bool bVar1;
  longlong lVar2;
  u64 uVar3;
  uint uVar4;
  uint uVar5;
  uint *puVar6;
  uint *puVar7;
  int iVar8;
  uint uVar9;
  int *piVar10;
  uint uVar11;
  int iVar12;
  uint *puVar13;
  uint uVar14;
  uint *puVar15;
  u8 *puVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  u8 *puVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  int iVar26;
  int iVar27;
  u64 *puVar28;
  uint uVar29;
  ulonglong uVar30;
  uint local_4034;
  undefined8 local_4030;
  uint uStack_2030;
  int local_202c [2049];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar21 = 1;
  }
  else {
    uVar5 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar21 = 8;
    if (uVar5 < 8) {
      uVar21 = uVar5;
    }
  }
  uVar11 = (((bits & 0xfff8) >> 3) + (uint)((bits & 7) != 0) + uVar21) - 1 & -uVar21;
  uVar9 = uVar11 & 0xffff;
  uVar5 = uVar9 >> 2;
                    /* Unresolved local var: i32 v_sign@[???]
                       Unresolved local var: i32 u_sign@[???] */
  uVar21 = uVar5 - 1;
  uVar23 = *(uint *)(v_p + uVar21 * 4);
  uVar24 = *(uint *)(u_p + uVar21 * 4);
  iVar26 = uVar5 * 4;
  if (((int)uVar24 < 0) && ((uVar11 & 0xffff) != 0)) {
                    /* Unresolved local var: u1 ov@[???] */
    uVar18 = 1;
    puVar7 = (uint *)u_p;
    puVar6 = (uint *)t_p;
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar19 = *puVar7;
      puVar7 = puVar7 + 1;
      uVar18 = ~uVar19 + uVar18;
      *puVar6 = uVar18;
      puVar6 = puVar6 + 1;
      uVar18 = (uint)(uVar18 < ~uVar19);
    } while (puVar6 != (uint *)(t_p + iVar26));
  }
  if ((int)uVar23 < 0) {
                    /* Unresolved local var: u1 ov@[???] */
    puVar7 = (uint *)(t_p + uVar9);
    if ((uVar11 & 0xffff) == 0) {
      v_p = (u8 *)puVar7;
      if ((int)uVar24 < 0) {
        u_p = t_p;
      }
      goto LAB_00033c2c;
    }
    uVar11 = 1;
    puVar6 = puVar7;
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar18 = *(uint *)v_p;
      v_p = (u8 *)((int)v_p + 4);
      uVar11 = ~uVar18 + uVar11;
      *puVar6 = uVar11;
      puVar6 = puVar6 + 1;
      uVar11 = (uint)(uVar11 < ~uVar18);
    } while (puVar6 != (uint *)(t_p + iVar26 + uVar9));
    if ((int)uVar24 < 0) {
      u_p = t_p;
    }
  }
  else {
    if ((int)uVar24 < 0) {
      u_p = t_p;
    }
                    /* Unresolved local var: u32[2048] vn@[DW_OP_breg29(sp): +52]
                       Unresolved local var: u32[2049] un@[DW_OP_breg29(sp): +8244]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
    puVar7 = (uint *)v_p;
    if ((uVar11 & 0xffff) == 0) goto LAB_00033c2c;
  }
  puVar20 = q_p;
  do {
    puVar20[0] = 0;
    puVar20[1] = 0;
    puVar20[2] = 0;
    puVar20[3] = 0;
    uVar9 = uVar9 - 4;
    puVar20 = puVar20 + 4;
    v_p = (u8 *)puVar7;
  } while (uVar9 != 0);
LAB_00033c2c:
  piVar10 = local_202c;
  uVar9 = -uVar5;
  puVar16 = u_p + -8;
  puVar7 = &uStack_2030;
  puVar20 = u_p;
  while( true ) {
    puVar20 = puVar20 + -4;
    uVar11 = *(uint *)(puVar20 + iVar26);
    if (uVar11 != 0) break;
    uVar9 = uVar9 + 1;
    piVar10 = piVar10 + -1;
    puVar7 = puVar7 + -1;
    puVar16 = puVar16 + -4;
    if (uVar9 == 0) goto LAB_00033cc0;
  }
  uVar18 = *(uint *)((int)v_p + uVar21 * 4);
  uVar14 = ~uVar9;
  uVar19 = uVar5;
  if (uVar18 == 0) {
    puVar6 = (uint *)((int)v_p + (uVar5 - 2) * 4);
    do {
      uVar19 = uVar21;
      uVar18 = *puVar6;
      puVar6 = puVar6 + -1;
      uVar21 = uVar19 - 1;
    } while (uVar18 == 0);
  }
  if (uVar21 <= uVar14) {
    uVar18 = LZCOUNT(uVar18);
    puVar6 = (uint *)((int)&local_4030 + 4);
    uVar22 = (int)((0x20 - uVar18) * 0x4000000) >> 0x1a;
    bVar1 = (int)uVar22 < 0;
    if (uVar21 != 0) {
      puVar13 = (uint *)((int)v_p + uVar21 * 4);
      puVar15 = puVar6 + uVar21;
      uVar29 = uVar21;
      uVar17 = *puVar13;
      do {
        puVar13 = puVar13 + -1;
        uVar4 = *puVar13;
        uVar29 = uVar29 - 1;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg13(t5)] */
        uVar25 = uVar4 >> (uVar22 & 0x1f);
        if (bVar1) {
          uVar25 = 0;
        }
        *puVar15 = uVar25 | uVar17 << (uVar18 & 0x1f);
        puVar15 = puVar15 + -1;
        uVar17 = uVar4;
      } while (uVar29 != 0);
    }
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg12(t4): 0;
                       DW_OP_stack_value] */
    local_4030._4_4_ = *(uint *)v_p << (uVar18 & 0x1f);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg13(t5)] */
    uVar29 = uVar11 >> (uVar22 & 0x1f);
    if (bVar1) {
      uVar29 = 0;
    }
    piVar10[uVar5] = uVar29;
    if (uVar9 != 0xffffffff) {
      puVar7 = puVar7 + uVar5;
      puVar13 = (uint *)(puVar16 + iVar26);
      do {
        uVar29 = *puVar13;
        puVar13 = puVar13 + -1;
        uVar14 = uVar14 - 1;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg13(t5)] */
        uVar17 = uVar29 >> (uVar22 & 0x1f);
        if (bVar1) {
          uVar17 = 0;
        }
        *puVar7 = uVar17 | uVar11 << (uVar18 & 0x1f);
        puVar7 = puVar7 + -1;
        uVar11 = uVar29;
      } while (uVar14 != 0);
    }
    uVar11 = puVar6[uVar21];
    iVar8 = -(uVar19 + uVar9);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg12(t4): 0;
                       DW_OP_stack_value] */
    local_202c[0] = *(int *)u_p << (uVar18 & 0x1f);
    puVar7 = (uint *)(piVar10 + (uVar5 - uVar19));
    do {
      puVar28 = (u64 *)((int)&local_4030 + (uVar21 + iVar8 + 0x801) * 4);
      uVar3 = *puVar28;
      iVar27 = *(int *)((int)puVar28 + 4);
      uVar30 = __udivdi3(*puVar28,(ulonglong)uVar11);
      lVar2 = (uVar30 & 0xffffffff) * (ulonglong)uVar11;
      uVar5 = (uint)lVar2;
      iVar27 = (iVar27 - ((int)((ulonglong)lVar2 >> 0x20) + (int)(uVar30 >> 0x20) * uVar11)) -
               (uint)((uint)uVar3 < uVar5);
      uVar5 = (uint)uVar3 - uVar5;
      if (uVar21 == 0) {
        do {
          iVar12 = (int)(uVar30 >> 0x20);
          if (iVar12 == 0) break;
          uVar30 = CONCAT44(iVar12 - (uint)((int)uVar30 == 0),(int)uVar30 + -1);
          iVar12 = iVar27 + (uint)(uVar5 + uVar11 < uVar5);
          iVar27 = 0;
          uVar5 = uVar5 + uVar11;
        } while (iVar12 == 0);
      }
      else {
        do {
          iVar12 = (int)(uVar30 >> 0x20);
          if (iVar12 == 0) {
            lVar2 = (uVar30 & 0xffffffff) * (ulonglong)*(uint *)((int)&local_4030 + uVar21 * 4);
            uVar9 = (uint)((ulonglong)lVar2 >> 0x20);
            bVar1 = uVar5 < uVar9;
            if (uVar9 == uVar5) {
              bVar1 = *(uint *)((int)puVar28 + -4) < (uint)lVar2;
            }
            if (!bVar1) break;
          }
          uVar30 = CONCAT44(iVar12 - (uint)((int)uVar30 == 0),(int)uVar30 + -1);
          iVar12 = iVar27 + (uint)(uVar5 + uVar11 < uVar5);
          iVar27 = 0;
          uVar5 = uVar5 + uVar11;
        } while (iVar12 == 0);
      }
      iVar27 = 0;
      uVar5 = 0;
      puVar13 = puVar6;
      iVar12 = uVar21 + 1;
      puVar15 = puVar7;
      do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
        uVar9 = *puVar13;
        puVar13 = puVar13 + 1;
        iVar12 = iVar12 + -1;
        lVar2 = (uVar30 & 0xffffffff) * (ulonglong)uVar9;
        uVar19 = uVar5 + (int)lVar2;
        uVar18 = (int)((ulonglong)lVar2 >> 0x20) + (int)(uVar30 >> 0x20) * uVar9;
        iVar27 = iVar27 + (uint)(uVar19 < uVar5) + (uint)(*puVar15 < uVar19);
        *puVar15 = *puVar15 - uVar19;
        uVar5 = uVar18 + iVar27;
        uVar9 = -iVar27;
        iVar27 = -(((int)uVar9 >> 0x1f) + (uint)(uVar18 < uVar9));
        puVar15 = puVar15 + 1;
      } while (iVar12 != 0);
      uVar9 = *(uint *)((int)puVar28 + 4);
      *(uint *)((int)puVar28 + 4) = uVar9 - uVar5;
      *(int *)(q_p + iVar8 * 4) = (int)uVar30;
      if ((int)-(iVar27 + (uint)(uVar9 < uVar5)) < 0) {
                    /* Unresolved local var: u64 carry2@[???] */
        uVar5 = 0;
        *(int *)(q_p + iVar8 * 4) = (int)uVar30 + -1;
        piVar10 = (int *)&local_4030;
        puVar13 = puVar7;
        iVar27 = uVar21 + 1;
        do {
          piVar10 = piVar10 + 1;
                    /* Unresolved local var: u64 t2@[???] */
          iVar12 = *piVar10;
          iVar27 = iVar27 + -1;
          uVar9 = uVar5 + *puVar13;
          *puVar13 = uVar9 + iVar12;
          puVar13 = puVar13 + 1;
          uVar5 = (uint)(uVar9 < uVar5) + (uint)(uVar9 + iVar12 < uVar9);
        } while (iVar27 != 0);
        *(uint *)((int)puVar28 + 4) = *(int *)((int)puVar28 + 4) + uVar5;
      }
                    /* Unresolved local var: u64 uu@[???]
                       Unresolved local var: u64 qhat@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: i64 carry@[???]
                       Unresolved local var: i64 t@[???] */
      puVar7 = puVar7 + -1;
      bVar1 = iVar8 != 0;
      iVar8 = iVar8 + -1;
    } while (bVar1);
  }
LAB_00033cc0:
  if ((int)(uVar23 ^ uVar24) < 0) {
    puVar7 = (uint *)(q_p + iVar26);
    uVar21 = 1;
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar5 = *(uint *)q_p;
      uVar21 = ~uVar5 + uVar21;
      *(uint *)q_p = uVar21;
      q_p = (u8 *)((int)q_p + 4);
      uVar21 = (uint)(uVar21 < ~uVar5);
    } while ((uint *)q_p != puVar7);
  }
  return;
}

