
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void __divei4(u8 *q_p,u8 *u_p,u8 *v_p,usize bits)

{
  bool bVar1;
  longlong lVar2;
  u64 uVar3;
  uint uVar4;
  uint *puVar5;
  uint uVar6;
  uint *puVar7;
  uint uVar8;
  uint uVar9;
  uint *puVar10;
  int iVar11;
  uint uVar12;
  u8 *puVar13;
  uint *puVar14;
  uint *puVar15;
  int iVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  int iVar24;
  u64 *puVar25;
  ulonglong uVar26;
  uint local_4034;
  undefined8 local_4030;
  int local_202c;
  uint auStack_2028 [2048];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar4 = 1;
  }
  else {
    uVar9 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar4 = 8;
    if (uVar9 < 8) {
      uVar4 = uVar9;
    }
  }
  uVar12 = (((bits & 0xfff8) >> 3) + (uint)((bits & 7) != 0) + uVar4) - 1 & -uVar4;
  uVar9 = uVar12 & 0xffff;
  uVar19 = uVar9 >> 2;
                    /* Unresolved local var: i32 u_sign@[???]
                       Unresolved local var: i32 v_sign@[???] */
  uVar23 = uVar19 - 1;
  uVar4 = *(uint *)(u_p + uVar23 * 4);
  uVar21 = *(uint *)(v_p + uVar23 * 4);
  if (((int)uVar4 < 0) && ((uVar12 & 0xffff) != 0)) {
    uVar17 = 1;
    puVar14 = (uint *)u_p;
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar18 = *puVar14;
      uVar17 = ~uVar18 + uVar17;
      *puVar14 = uVar17;
      puVar14 = puVar14 + 1;
      uVar17 = (uint)(uVar17 < ~uVar18);
    } while (puVar14 != (uint *)(u_p + uVar19 * 4));
  }
  if (((int)uVar21 < 0) && ((uVar12 & 0xffff) != 0)) {
    uVar12 = 1;
    puVar14 = (uint *)v_p;
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar17 = *puVar14;
      uVar12 = ~uVar17 + uVar12;
      *puVar14 = uVar12;
      puVar14 = puVar14 + 1;
      uVar12 = (uint)(uVar12 < ~uVar17);
    } while (puVar14 != (uint *)(v_p + uVar19 * 4));
  }
  else {
                    /* Unresolved local var: u32[2048] vn@[DW_OP_breg29(sp): +52]
                       Unresolved local var: u32[2049] un@[DW_OP_breg29(sp): +8244]
                       Unresolved local var: usize m@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
    if ((uVar12 & 0xffff) == 0) goto LAB_00033048;
  }
  puVar13 = q_p;
  do {
    puVar13[0] = 0;
    puVar13[1] = 0;
    puVar13[2] = 0;
    puVar13[3] = 0;
    uVar9 = uVar9 - 4;
    puVar13 = puVar13 + 4;
  } while (uVar9 != 0);
LAB_00033048:
  uVar12 = *(uint *)(u_p + uVar23 * 4);
  uVar9 = uVar23;
  if (uVar12 == 0) {
    puVar14 = (uint *)(u_p + uVar19 * 4 + -8);
    do {
      if (uVar9 == 0) goto LAB_000330bc;
      uVar12 = *puVar14;
      uVar9 = uVar9 - 1;
      puVar14 = puVar14 + -1;
    } while (uVar12 == 0);
  }
  uVar17 = *(uint *)(v_p + uVar23 * 4);
  if (uVar17 == 0) {
    puVar14 = (uint *)(v_p + uVar19 * 4 + -8);
    do {
      uVar17 = *puVar14;
      puVar14 = puVar14 + -1;
      uVar23 = uVar23 - 1;
    } while (uVar17 == 0);
  }
  if (uVar23 <= uVar9) {
    uVar18 = LZCOUNT(uVar17);
    puVar14 = (uint *)((int)&local_4030 + 4);
    uVar17 = (int)((0x20 - uVar18) * 0x4000000) >> 0x1a;
    bVar1 = (int)uVar17 < 0;
    if (uVar23 != 0) {
      puVar5 = (uint *)(v_p + uVar23 * 4);
      puVar7 = puVar14 + uVar23;
      uVar20 = uVar23;
      uVar8 = *puVar5;
      do {
        puVar5 = puVar5 + -1;
        uVar6 = *puVar5;
        uVar20 = uVar20 - 1;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg8(t0)] */
        uVar22 = uVar6 >> (uVar17 & 0x1f);
        if (bVar1) {
          uVar22 = 0;
        }
        *puVar7 = uVar22 | uVar8 << (uVar18 & 0x1f);
        puVar7 = puVar7 + -1;
        uVar8 = uVar6;
      } while (uVar20 != 0);
    }
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg8(t0)] */
    uVar20 = uVar12 >> (uVar17 & 0x1f);
    iVar11 = *(int *)v_p;
    puVar5 = (uint *)((int)&local_4030 + (uVar9 + 0x801) * 4);
    if (bVar1) {
      uVar20 = 0;
    }
    auStack_2028[uVar9] = uVar20;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg24(t8): 0;
                       DW_OP_stack_value] */
    local_4030._4_4_ = iVar11 << (uVar18 & 0x1f);
    if (uVar9 != 0) {
      puVar7 = (uint *)(u_p + uVar9 * 4);
      uVar20 = uVar9;
      do {
        puVar7 = puVar7 + -1;
        uVar8 = *puVar7;
        uVar20 = uVar20 - 1;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg8(t0)] */
        uVar6 = uVar8 >> (uVar17 & 0x1f);
        if (bVar1) {
          uVar6 = 0;
        }
        *puVar5 = uVar6 | uVar12 << (uVar18 & 0x1f);
        puVar5 = puVar5 + -1;
        uVar12 = uVar8;
      } while (uVar20 != 0);
    }
    iVar11 = uVar9 - uVar23;
    uVar12 = puVar14[uVar23];
    puVar5 = (uint *)((int)&local_4030 + (uVar23 + 2) * 4);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg24(t8): 0;
                       DW_OP_stack_value] */
    local_202c = *(int *)u_p << (uVar18 & 0x1f);
    puVar7 = (uint *)((int)&local_4030 + ((uVar9 + 0x801) - uVar23) * 4);
    do {
      puVar25 = (u64 *)((int)&local_4030 + (uVar23 + iVar11 + 0x801) * 4);
      uVar3 = *puVar25;
      iVar24 = *(int *)((int)puVar25 + 4);
      uVar26 = __udivdi3(*puVar25,(ulonglong)uVar12);
      lVar2 = (uVar26 & 0xffffffff) * (ulonglong)uVar12;
      uVar9 = (uint)lVar2;
      iVar24 = (iVar24 - ((int)((ulonglong)lVar2 >> 0x20) + (int)(uVar26 >> 0x20) * uVar12)) -
               (uint)((uint)uVar3 < uVar9);
      uVar9 = (uint)uVar3 - uVar9;
      if (uVar23 == 0) {
        do {
          iVar16 = (int)(uVar26 >> 0x20);
          if (iVar16 == 0) break;
          uVar26 = CONCAT44(iVar16 - (uint)((int)uVar26 == 0),(int)uVar26 + -1);
          iVar16 = iVar24 + (uint)(uVar9 + uVar12 < uVar9);
          iVar24 = 0;
          uVar9 = uVar9 + uVar12;
        } while (iVar16 == 0);
      }
      else {
        do {
          iVar16 = (int)(uVar26 >> 0x20);
          if (iVar16 == 0) {
            lVar2 = (uVar26 & 0xffffffff) * (ulonglong)*(uint *)((int)&local_4030 + uVar23 * 4);
            uVar17 = (uint)((ulonglong)lVar2 >> 0x20);
            bVar1 = uVar9 < uVar17;
            if (uVar17 == uVar9) {
              bVar1 = *(uint *)((int)puVar25 + -4) < (uint)lVar2;
            }
            if (!bVar1) break;
          }
          uVar26 = CONCAT44(iVar16 - (uint)((int)uVar26 == 0),(int)uVar26 + -1);
          iVar16 = iVar24 + (uint)(uVar9 + uVar12 < uVar9);
          iVar24 = 0;
          uVar9 = uVar9 + uVar12;
        } while (iVar16 == 0);
      }
      iVar24 = 0;
      uVar9 = 0;
      puVar15 = puVar7;
      puVar10 = puVar14;
      do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
        uVar17 = *puVar10;
        puVar10 = puVar10 + 1;
        lVar2 = (uVar26 & 0xffffffff) * (ulonglong)uVar17;
        uVar20 = uVar9 + (int)lVar2;
        uVar18 = (int)((ulonglong)lVar2 >> 0x20) + (int)(uVar26 >> 0x20) * uVar17;
        iVar24 = iVar24 + (uint)(uVar20 < uVar9) + (uint)(*puVar15 < uVar20);
        *puVar15 = *puVar15 - uVar20;
        uVar9 = uVar18 + iVar24;
        uVar17 = -iVar24;
        iVar24 = -(((int)uVar17 >> 0x1f) + (uint)(uVar18 < uVar17));
        puVar15 = puVar15 + 1;
      } while (puVar10 != puVar5);
      uVar17 = *(uint *)((int)puVar25 + 4);
      *(uint *)((int)puVar25 + 4) = uVar17 - uVar9;
      *(int *)(q_p + iVar11 * 4) = (int)uVar26;
      if ((int)-(iVar24 + (uint)(uVar17 < uVar9)) < 0) {
                    /* Unresolved local var: u64 carry2@[???] */
        uVar9 = 0;
        *(int *)(q_p + iVar11 * 4) = (int)uVar26 + -1;
        puVar10 = (uint *)((int)&local_4030 + 4);
        puVar15 = puVar7;
        do {
                    /* Unresolved local var: u64 t2@[???] */
          uVar18 = *puVar10;
          puVar10 = puVar10 + 1;
          uVar17 = uVar9 + *puVar15;
          *puVar15 = uVar17 + uVar18;
          puVar15 = puVar15 + 1;
          uVar9 = (uint)(uVar17 < uVar9) + (uint)(uVar17 + uVar18 < uVar17);
        } while (puVar10 != puVar5);
        *(uint *)((int)puVar25 + 4) = *(int *)((int)puVar25 + 4) + uVar9;
      }
                    /* Unresolved local var: u64 uu@[???]
                       Unresolved local var: u64 qhat@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: i64 carry@[???]
                       Unresolved local var: i64 t@[???] */
      puVar7 = puVar7 + -1;
      bVar1 = iVar11 != 0;
      iVar11 = iVar11 + -1;
    } while (bVar1);
  }
LAB_000330bc:
  if ((int)(uVar21 ^ uVar4) < 0) {
    uVar4 = 1;
    puVar14 = (uint *)(q_p + uVar19 * 4);
    do {
                    /* Unresolved local var: u32 new@[???] */
      uVar9 = *(uint *)q_p;
      uVar4 = ~uVar9 + uVar4;
      *(uint *)q_p = uVar4;
      q_p = (u8 *)((int)q_p + 4);
      uVar4 = (uint)(uVar4 < ~uVar9);
    } while ((uint *)q_p != puVar14);
  }
  return;
}

