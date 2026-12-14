
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void __modei5(u8 *r_p,u8 *u_p,u8 *v_p,u8 *t_p,usize bits)

{
  bool bVar1;
  bool bVar2;
  longlong lVar3;
  u64 uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint *puVar8;
  uint *puVar9;
  uint uVar10;
  uint *puVar11;
  int iVar12;
  uint *puVar13;
  uint *puVar14;
  uint *puVar15;
  uint uVar16;
  int iVar17;
  uint uVar18;
  u8 *puVar19;
  uint uVar20;
  uint uVar21;
  u8 *puVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  undefined8 *puVar26;
  u64 *puVar27;
  int iVar28;
  int iVar29;
  uint uVar30;
  ulonglong uVar31;
  uint local_4030 [2048];
  uint uStack_2030;
  undefined8 local_202c;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar30 = 1;
  }
  else {
    uVar7 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar30 = 8;
    if (uVar7 < 8) {
      uVar30 = uVar7;
    }
  }
  uVar24 = (((bits & 0xfff8) >> 3) + (uint)((bits & 7) != 0) + uVar30) - 1 & -uVar30;
  uVar10 = uVar24 & 0xffff;
  uVar7 = uVar10 >> 2;
                    /* Unresolved local var: i32 v_sign@[???]
                       Unresolved local var: i32 u_sign@[???] */
  uVar30 = uVar7 - 1;
  iVar17 = *(int *)(v_p + uVar30 * 4);
  iVar29 = *(int *)(u_p + uVar30 * 4);
  iVar28 = uVar7 * 4;
  if ((iVar29 < 0) && ((uVar24 & 0xffff) != 0)) {
                    /* Unresolved local var: u1 ov@[???] */
    uVar20 = 1;
    puVar9 = (uint *)u_p;
    puVar8 = (uint *)t_p;
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar21 = *puVar9;
      puVar9 = puVar9 + 1;
      uVar20 = ~uVar21 + uVar20;
      *puVar8 = uVar20;
      puVar8 = puVar8 + 1;
      uVar20 = (uint)(uVar20 < ~uVar21);
    } while (puVar8 != (uint *)(t_p + iVar28));
  }
  if (iVar17 < 0) {
                    /* Unresolved local var: u1 ov@[???] */
    puVar9 = (uint *)(t_p + uVar10);
    if ((uVar24 & 0xffff) == 0) {
      v_p = (u8 *)puVar9;
      if (iVar29 < 0) {
        u_p = t_p;
      }
      goto LAB_000335dc;
    }
    uVar24 = 1;
    puVar8 = puVar9;
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar20 = *(uint *)v_p;
      v_p = (u8 *)((int)v_p + 4);
      uVar24 = ~uVar20 + uVar24;
      *puVar8 = uVar24;
      puVar8 = puVar8 + 1;
      uVar24 = (uint)(uVar24 < ~uVar20);
    } while (puVar8 != (uint *)(t_p + iVar28 + uVar10));
    if (iVar29 < 0) {
      u_p = t_p;
    }
  }
  else {
    if (iVar29 < 0) {
      u_p = t_p;
    }
                    /* Unresolved local var: u32[2048] vn@[DW_OP_breg29(sp): +68]
                       Unresolved local var: u32[2049] un@[DW_OP_breg29(sp): +8260]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
    puVar9 = (uint *)v_p;
    if ((uVar24 & 0xffff) == 0) goto LAB_000335dc;
  }
  puVar22 = r_p;
  uVar24 = uVar10;
  do {
    puVar22[0] = 0;
    puVar22[1] = 0;
    puVar22[2] = 0;
    puVar22[3] = 0;
    uVar24 = uVar24 - 4;
    puVar22 = puVar22 + 4;
    v_p = (u8 *)puVar9;
  } while (uVar24 != 0);
LAB_000335dc:
  puVar26 = &local_202c;
  uVar24 = -uVar7;
  puVar19 = u_p + -8;
  puVar9 = &uStack_2030;
  puVar22 = u_p;
  while( true ) {
    puVar22 = puVar22 + -4;
    uVar20 = *(uint *)(puVar22 + iVar28);
    if (uVar20 != 0) break;
    uVar24 = uVar24 + 1;
    puVar26 = (undefined8 *)((int)puVar26 + -4);
    puVar9 = puVar9 + -1;
    puVar19 = puVar19 + -4;
    if (uVar24 == 0) goto joined_r0x00033664;
  }
  uVar21 = *(uint *)((int)v_p + uVar30 * 4);
  uVar16 = ~uVar24;
  uVar6 = uVar7;
  if (uVar21 == 0) {
    puVar8 = (uint *)((int)v_p + (uVar7 - 2) * 4);
    do {
      uVar6 = uVar30;
      uVar21 = *puVar8;
      puVar8 = puVar8 + -1;
      uVar30 = uVar6 - 1;
    } while (uVar21 == 0);
  }
  if (uVar16 < uVar30) {
    if (uVar10 != 0) {
      puVar22 = r_p;
      do {
        *puVar22 = *u_p;
        puVar22 = puVar22 + 1;
        u_p = u_p + 1;
      } while (puVar22 != r_p + uVar10);
    }
  }
  else {
    uVar10 = LZCOUNT(uVar21);
    puVar8 = local_4030 + 1;
    uVar21 = (int)((0x20 - uVar10) * 0x4000000) >> 0x1a;
    bVar2 = (int)uVar21 < 0;
    if (uVar30 != 0) {
      puVar15 = (uint *)((int)v_p + uVar30 * 4);
      puVar11 = puVar8 + uVar30;
      uVar23 = uVar30;
      uVar18 = *puVar15;
      do {
        puVar15 = puVar15 + -1;
        uVar5 = *puVar15;
        uVar23 = uVar23 - 1;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg18(s2)] */
        uVar25 = uVar5 >> (uVar21 & 0x1f);
        if (bVar2) {
          uVar25 = 0;
        }
        *puVar11 = uVar25 | uVar18 << (uVar10 & 0x1f);
        puVar11 = puVar11 + -1;
        uVar18 = uVar5;
      } while (uVar23 != 0);
    }
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg17(s1): 0;
                       DW_OP_stack_value] */
    local_4030[1] = *(uint *)v_p << (uVar10 & 0x1f);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg18(s2)] */
    uVar23 = uVar20 >> (uVar21 & 0x1f);
    if (bVar2) {
      uVar23 = 0;
    }
    *(uint *)((int)puVar26 + uVar7 * 4) = uVar23;
    if (uVar24 != 0xffffffff) {
      puVar9 = puVar9 + uVar7;
      puVar15 = (uint *)(puVar19 + iVar28);
      do {
        uVar23 = *puVar15;
        puVar15 = puVar15 + -1;
        uVar16 = uVar16 - 1;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg18(s2)] */
        uVar18 = uVar23 >> (uVar21 & 0x1f);
        if (bVar2) {
          uVar18 = 0;
        }
        *puVar9 = uVar18 | uVar20 << (uVar10 & 0x1f);
        puVar9 = puVar9 + -1;
        uVar20 = uVar23;
      } while (uVar16 != 0);
    }
    puVar9 = (uint *)&local_202c;
    puVar15 = puVar9 + uVar30;
    local_4030[0] = -(uVar6 + uVar24);
    puVar11 = (uint *)((int)puVar26 + (uVar7 - uVar6) * 4);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg29(sp): +40;
                       DW_OP_deref_size: 4; DW_OP_stack_value] */
    local_202c._0_4_ = *(int *)u_p << (uVar10 & 0x1f);
    uVar7 = puVar8[uVar30];
    do {
      puVar27 = (u64 *)(puVar15 + local_4030[0]);
      uVar4 = *puVar27;
      iVar17 = *(int *)((int)puVar27 + 4);
      uVar31 = __udivdi3(*puVar27,(ulonglong)uVar7);
      lVar3 = (uVar31 & 0xffffffff) * (ulonglong)uVar7;
      uVar24 = (uint)lVar3;
      iVar17 = (iVar17 - ((int)((ulonglong)lVar3 >> 0x20) + (int)(uVar31 >> 0x20) * uVar7)) -
               (uint)((uint)uVar4 < uVar24);
      uVar24 = (uint)uVar4 - uVar24;
      if (uVar30 == 0) {
        do {
          iVar12 = (int)(uVar31 >> 0x20);
          if (iVar12 == 0) break;
          uVar31 = CONCAT44(iVar12 - (uint)((int)uVar31 == 0),(int)uVar31 + -1);
          iVar12 = iVar17 + (uint)(uVar24 + uVar7 < uVar24);
          iVar17 = 0;
          uVar24 = uVar24 + uVar7;
        } while (iVar12 == 0);
      }
      else {
        do {
          iVar12 = (int)(uVar31 >> 0x20);
          if (iVar12 == 0) {
            lVar3 = (uVar31 & 0xffffffff) * (ulonglong)local_4030[uVar30];
            uVar20 = (uint)((ulonglong)lVar3 >> 0x20);
            bVar1 = uVar24 < uVar20;
            if (uVar20 == uVar24) {
              bVar1 = *(uint *)((int)puVar27 + -4) < (uint)lVar3;
            }
            if (!bVar1) break;
          }
          uVar31 = CONCAT44(iVar12 - (uint)((int)uVar31 == 0),(int)uVar31 + -1);
          iVar12 = iVar17 + (uint)(uVar24 + uVar7 < uVar24);
          iVar17 = 0;
          uVar24 = uVar24 + uVar7;
        } while (iVar12 == 0);
      }
      iVar17 = 0;
      uVar24 = 0;
      puVar13 = puVar8;
      iVar12 = uVar30 + 1;
      puVar14 = puVar11;
      do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
        uVar20 = *puVar13;
        puVar13 = puVar13 + 1;
        iVar12 = iVar12 + -1;
        lVar3 = (uVar31 & 0xffffffff) * (ulonglong)uVar20;
        uVar16 = uVar24 + (int)lVar3;
        uVar6 = (int)((ulonglong)lVar3 >> 0x20) + (int)(uVar31 >> 0x20) * uVar20;
        iVar17 = iVar17 + (uint)(uVar16 < uVar24) + (uint)(*puVar14 < uVar16);
        *puVar14 = *puVar14 - uVar16;
        uVar24 = uVar6 + iVar17;
        uVar20 = -iVar17;
        iVar17 = -(((int)uVar20 >> 0x1f) + (uint)(uVar6 < uVar20));
        puVar14 = puVar14 + 1;
      } while (iVar12 != 0);
      uVar20 = *(uint *)((int)puVar27 + 4);
      *(uint *)((int)puVar27 + 4) = uVar20 - uVar24;
      if ((int)-(iVar17 + (uint)(uVar20 < uVar24)) < 0) {
        puVar13 = local_4030;
        uVar24 = 0;
        puVar14 = puVar11;
        iVar17 = uVar30 + 1;
        do {
          puVar13 = puVar13 + 1;
                    /* Unresolved local var: u64 carry2@[???]
                       Unresolved local var: u64 t2@[???] */
          uVar6 = *puVar13;
          iVar17 = iVar17 + -1;
          uVar20 = uVar24 + *puVar14;
          *puVar14 = uVar20 + uVar6;
          puVar14 = puVar14 + 1;
          uVar24 = (uint)(uVar20 < uVar24) + (uint)(uVar20 + uVar6 < uVar20);
        } while (iVar17 != 0);
        *(uint *)((int)puVar27 + 4) = *(int *)((int)puVar27 + 4) + uVar24;
      }
                    /* Unresolved local var: u64 uu@[???]
                       Unresolved local var: u64 qhat@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: i64 carry@[???]
                       Unresolved local var: i64 t@[???] */
      puVar11 = puVar11 + -1;
      bVar1 = local_4030[0] != 0;
      local_4030[0] = local_4030[0] - 1;
    } while (bVar1);
    iVar17 = uVar30 + 1;
    puVar8 = (uint *)r_p;
    do {
      puVar9 = puVar9 + 1;
      uVar7 = *puVar9;
      iVar17 = iVar17 + -1;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg8(t0)] */
      uVar24 = uVar7 << (uVar21 & 0x1f);
      if (bVar2) {
        uVar24 = 0;
      }
      *puVar8 = uVar24 | (uint)local_202c >> (uVar10 & 0x1f);
      puVar8 = puVar8 + 1;
      local_202c._0_4_ = uVar7;
    } while (iVar17 != 0);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg7(a3): 0;
                       DW_OP_stack_value] */
    *(uint *)(r_p + uVar30 * 4) = *puVar15 >> (uVar10 & 0x1f);
  }
joined_r0x00033664:
  if (iVar29 < 0) {
    puVar9 = (uint *)(r_p + iVar28);
    uVar30 = 1;
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar7 = *(uint *)r_p;
      uVar30 = ~uVar7 + uVar30;
      *(uint *)r_p = uVar30;
      r_p = (u8 *)((int)r_p + 4);
      uVar30 = (uint)(uVar30 < ~uVar7);
    } while ((uint *)r_p != puVar9);
  }
  return;
}

