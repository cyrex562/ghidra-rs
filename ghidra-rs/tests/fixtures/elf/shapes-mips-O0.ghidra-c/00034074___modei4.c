
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void __modei4(u8 *r_p,u8 *u_p,u8 *v_p,usize bits)

{
  bool bVar1;
  bool bVar2;
  longlong lVar3;
  u64 uVar4;
  uint *puVar5;
  uint uVar6;
  uint *puVar7;
  uint uVar8;
  uint uVar9;
  uint *puVar10;
  uint *puVar11;
  uint *puVar12;
  int iVar13;
  uint *puVar14;
  int iVar15;
  u8 *puVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  int iVar24;
  u64 *puVar25;
  uint uVar26;
  ulonglong uVar27;
  uint local_4030 [2048];
  uint uStack_2030;
  undefined8 local_202c;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar9 = 1;
  }
  else {
    uVar21 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar9 = 8;
    if (uVar21 < 8) {
      uVar9 = uVar21;
    }
  }
  uVar23 = (((bits & 0xfff8) >> 3) + (uint)((bits & 7) != 0) + uVar9) - 1 & -uVar9;
  uVar9 = uVar23 & 0xffff;
  uVar21 = uVar9 >> 2;
                    /* Unresolved local var: i32 v_sign@[???]
                       Unresolved local var: i32 u_sign@[???] */
  uVar26 = uVar21 - 1;
  iVar15 = *(int *)(v_p + uVar26 * 4);
  uVar22 = *(uint *)(u_p + uVar26 * 4);
  if (((int)uVar22 < 0) && ((uVar23 & 0xffff) != 0)) {
    uVar19 = 1;
    puVar11 = (uint *)u_p;
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar20 = *puVar11;
      uVar19 = ~uVar20 + uVar19;
      *puVar11 = uVar19;
      puVar11 = puVar11 + 1;
      uVar19 = (uint)(uVar19 < ~uVar20);
    } while (puVar11 != (uint *)(u_p + uVar21 * 4));
  }
  if ((iVar15 < 0) && ((uVar23 & 0xffff) != 0)) {
    uVar23 = 1;
    puVar11 = (uint *)v_p;
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar19 = *puVar11;
      uVar23 = ~uVar19 + uVar23;
      *puVar11 = uVar23;
      puVar11 = puVar11 + 1;
      uVar23 = (uint)(uVar23 < ~uVar19);
    } while (puVar11 != (uint *)(v_p + uVar21 * 4));
  }
  else {
                    /* Unresolved local var: u32[2048] vn@[DW_OP_breg29(sp): +68]
                       Unresolved local var: u32[2049] un@[DW_OP_breg29(sp): +8260]
                       Unresolved local var: usize m@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
    if ((uVar23 & 0xffff) == 0) goto LAB_000341f8;
  }
  puVar16 = r_p;
  uVar23 = uVar9;
  do {
    puVar16[0] = 0;
    puVar16[1] = 0;
    puVar16[2] = 0;
    puVar16[3] = 0;
    uVar23 = uVar23 - 4;
    puVar16 = puVar16 + 4;
  } while (uVar23 != 0);
LAB_000341f8:
  uVar19 = *(uint *)(u_p + uVar26 * 4);
  uVar23 = uVar26;
  if (uVar19 == 0) {
    puVar11 = (uint *)(u_p + uVar21 * 4 + -8);
    do {
      if (uVar23 == 0) goto joined_r0x00034608;
      uVar19 = *puVar11;
      uVar23 = uVar23 - 1;
      puVar11 = puVar11 + -1;
    } while (uVar19 == 0);
  }
  iVar15 = *(int *)(v_p + uVar26 * 4);
  if (iVar15 == 0) {
    puVar16 = v_p + uVar21 * 4 + -8;
    do {
      iVar15 = *(int *)puVar16;
      puVar16 = puVar16 + -4;
      uVar26 = uVar26 - 1;
    } while (iVar15 == 0);
  }
  if (uVar23 < uVar26) {
    if (uVar9 != 0) {
      puVar16 = r_p;
      do {
        *puVar16 = *u_p;
        puVar16 = puVar16 + 1;
        u_p = u_p + 1;
      } while (puVar16 != r_p + uVar9);
    }
  }
  else {
    uVar9 = LZCOUNT(iVar15);
    puVar11 = local_4030 + 1;
    uVar20 = (int)((0x20 - uVar9) * 0x4000000) >> 0x1a;
    bVar2 = (int)uVar20 < 0;
    if (uVar26 != 0) {
      puVar5 = (uint *)(v_p + uVar26 * 4);
      puVar10 = puVar11 + uVar26;
      uVar17 = uVar26;
      uVar8 = *puVar5;
      do {
        puVar5 = puVar5 + -1;
        uVar6 = *puVar5;
        uVar17 = uVar17 - 1;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg15(t7)] */
        uVar18 = uVar6 >> (uVar20 & 0x1f);
        if (bVar2) {
          uVar18 = 0;
        }
        *puVar10 = uVar18 | uVar8 << (uVar9 & 0x1f);
        puVar10 = puVar10 + -1;
        uVar8 = uVar6;
      } while (uVar17 != 0);
    }
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg15(t7)] */
    uVar17 = uVar19 >> (uVar20 & 0x1f);
    puVar5 = (uint *)&local_202c;
    iVar15 = *(int *)v_p;
    puVar10 = puVar5 + uVar23;
    if (bVar2) {
      uVar17 = 0;
    }
    *(uint *)((int)&local_202c + uVar23 * 4 + 4) = uVar17;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg11(t3): 0;
                       DW_OP_stack_value] */
    local_4030[1] = iVar15 << (uVar9 & 0x1f);
    if (uVar23 != 0) {
      puVar7 = (uint *)(u_p + uVar23 * 4);
      uVar17 = uVar23;
      do {
        puVar7 = puVar7 + -1;
        uVar8 = *puVar7;
        uVar17 = uVar17 - 1;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg15(t7)] */
        uVar6 = uVar8 >> (uVar20 & 0x1f);
        if (bVar2) {
          uVar6 = 0;
        }
        *puVar10 = uVar6 | uVar19 << (uVar9 & 0x1f);
        puVar10 = puVar10 + -1;
        uVar19 = uVar8;
      } while (uVar17 != 0);
    }
    puVar10 = puVar5 + uVar26;
    iVar15 = uVar23 - uVar26;
    puVar7 = puVar5 + (uVar23 - uVar26);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg29(sp): +40;
                       DW_OP_deref_size: 4; DW_OP_stack_value] */
    local_202c._0_4_ = *(int *)u_p << (uVar9 & 0x1f);
    uVar23 = puVar11[uVar26];
    do {
      puVar25 = (u64 *)(puVar10 + iVar15);
      uVar4 = *puVar25;
      iVar24 = *(int *)((int)puVar25 + 4);
      uVar27 = __udivdi3(*puVar25,(ulonglong)uVar23);
      lVar3 = (uVar27 & 0xffffffff) * (ulonglong)uVar23;
      uVar19 = (uint)lVar3;
      iVar24 = (iVar24 - ((int)((ulonglong)lVar3 >> 0x20) + (int)(uVar27 >> 0x20) * uVar23)) -
               (uint)((uint)uVar4 < uVar19);
      uVar19 = (uint)uVar4 - uVar19;
      if (uVar26 == 0) {
        do {
          iVar13 = (int)(uVar27 >> 0x20);
          if (iVar13 == 0) break;
          uVar27 = CONCAT44(iVar13 - (uint)((int)uVar27 == 0),(int)uVar27 + -1);
          iVar13 = iVar24 + (uint)(uVar19 + uVar23 < uVar19);
          iVar24 = 0;
          uVar19 = uVar19 + uVar23;
        } while (iVar13 == 0);
      }
      else {
        do {
          iVar13 = (int)(uVar27 >> 0x20);
          if (iVar13 == 0) {
            lVar3 = (uVar27 & 0xffffffff) * (ulonglong)local_4030[uVar26];
            uVar17 = (uint)((ulonglong)lVar3 >> 0x20);
            bVar1 = uVar19 < uVar17;
            if (uVar17 == uVar19) {
              bVar1 = *(uint *)((int)puVar25 + -4) < (uint)lVar3;
            }
            if (!bVar1) break;
          }
          uVar27 = CONCAT44(iVar13 - (uint)((int)uVar27 == 0),(int)uVar27 + -1);
          iVar13 = iVar24 + (uint)(uVar19 + uVar23 < uVar19);
          iVar24 = 0;
          uVar19 = uVar19 + uVar23;
        } while (iVar13 == 0);
      }
      iVar24 = 0;
      uVar19 = 0;
      puVar14 = puVar11;
      puVar12 = puVar7;
      do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
        uVar17 = *puVar14;
        puVar14 = puVar14 + 1;
        lVar3 = (uVar27 & 0xffffffff) * (ulonglong)uVar17;
        uVar6 = uVar19 + (int)lVar3;
        uVar8 = (int)((ulonglong)lVar3 >> 0x20) + (int)(uVar27 >> 0x20) * uVar17;
        iVar24 = iVar24 + (uint)(uVar6 < uVar19) + (uint)(*puVar12 < uVar6);
        *puVar12 = *puVar12 - uVar6;
        uVar19 = uVar8 + iVar24;
        uVar17 = -iVar24;
        iVar24 = -(((int)uVar17 >> 0x1f) + (uint)(uVar8 < uVar17));
        puVar12 = puVar12 + 1;
      } while (puVar14 != local_4030 + uVar26 + 2);
      uVar17 = *(uint *)((int)puVar25 + 4);
      *(uint *)((int)puVar25 + 4) = uVar17 - uVar19;
      if ((int)-(iVar24 + (uint)(uVar17 < uVar19)) < 0) {
        puVar12 = local_4030 + 1;
        uVar19 = 0;
        puVar14 = puVar7;
        do {
                    /* Unresolved local var: u64 carry2@[???]
                       Unresolved local var: u64 t2@[???] */
          uVar8 = *puVar12;
          puVar12 = puVar12 + 1;
          uVar17 = uVar19 + *puVar14;
          *puVar14 = uVar17 + uVar8;
          puVar14 = puVar14 + 1;
          uVar19 = (uint)(uVar17 < uVar19) + (uint)(uVar17 + uVar8 < uVar17);
        } while (puVar12 != local_4030 + uVar26 + 2);
        *(uint *)((int)puVar25 + 4) = *(int *)((int)puVar25 + 4) + uVar19;
      }
                    /* Unresolved local var: u64 uu@[???]
                       Unresolved local var: u64 qhat@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: i64 carry@[???]
                       Unresolved local var: i64 t@[???] */
      puVar7 = puVar7 + -1;
      bVar1 = iVar15 != 0;
      iVar15 = iVar15 + -1;
    } while (bVar1);
    puVar11 = (uint *)r_p;
    do {
      puVar5 = puVar5 + 1;
      uVar23 = *puVar5;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg9(t1)] */
      uVar19 = uVar23 << (uVar20 & 0x1f);
      if (bVar2) {
        uVar19 = 0;
      }
      *puVar11 = uVar19 | (uint)local_202c >> (uVar9 & 0x1f);
      puVar11 = puVar11 + 1;
      local_202c._0_4_ = uVar23;
    } while (puVar11 != (uint *)((int)(r_p + uVar26 * 4) + 4));
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg8(t0): 0;
                       DW_OP_stack_value] */
    *(uint *)(r_p + uVar26 * 4) = *puVar10 >> (uVar9 & 0x1f);
  }
joined_r0x00034608:
  if ((int)uVar22 < 0) {
    uVar9 = 1;
    puVar11 = (uint *)(r_p + uVar21 * 4);
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar21 = *(uint *)r_p;
      uVar9 = ~uVar21 + uVar9;
      *(uint *)r_p = uVar9;
      r_p = (u8 *)((int)r_p + 4);
      uVar9 = (uint)(uVar9 < ~uVar21);
    } while ((uint *)r_p != puVar11);
  }
  return;
}

