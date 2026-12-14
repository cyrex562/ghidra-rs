
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void __umodei5(u8 *r_p,u8 *u_p,u8 *v_p,usize bits)

{
  bool bVar1;
  bool bVar2;
  longlong lVar3;
  u64 uVar4;
  uint *puVar5;
  uint uVar6;
  uint *puVar7;
  uint uVar8;
  u8 *puVar9;
  uint uVar10;
  int iVar11;
  uint *puVar12;
  uint *puVar13;
  uint *puVar14;
  int iVar15;
  uint uVar16;
  uint *puVar17;
  int iVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  u64 *puVar22;
  int iVar23;
  uint uVar24;
  ulonglong uVar25;
  uint in_stack_00000010;
  uint local_4030 [2048];
  uint uStack_2030;
  undefined8 local_202c;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (in_stack_00000010 == 0) {
    uVar16 = 1;
  }
  else {
    uVar21 = 1 << (0x20U - LZCOUNT(((in_stack_00000010 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) &
             0x1ffff;
    uVar16 = 8;
    if (uVar21 < 8) {
      uVar16 = uVar21;
    }
  }
  uVar21 = (((in_stack_00000010 & 0xfff8) >> 3) + (uint)((in_stack_00000010 & 7) != 0) + uVar16) - 1
           & -uVar16 & 0xffff;
                    /* Unresolved local var: u32[2048] vn@[DW_OP_breg29(sp): +52]
                       Unresolved local var: u32[2049] un@[DW_OP_breg29(sp): +8244]
                       Unresolved local var: usize m@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
  uVar16 = uVar21 >> 2;
  if (uVar21 != 0) {
    uVar8 = uVar21;
    puVar9 = r_p;
    do {
      puVar9[0] = 0;
      puVar9[1] = 0;
      puVar9[2] = 0;
      puVar9[3] = 0;
      uVar8 = uVar8 - 4;
      puVar9 = puVar9 + 4;
    } while (uVar8 != 0);
  }
  uVar24 = uVar16 - 1;
  uVar10 = *(uint *)(u_p + uVar24 * 4);
  uVar8 = uVar24;
  if (uVar10 == 0) {
    puVar14 = (uint *)(u_p + uVar16 * 4 + -8);
    do {
      if (uVar8 == 0) {
        return;
      }
      uVar10 = *puVar14;
      uVar8 = uVar8 - 1;
      puVar14 = puVar14 + -1;
    } while (uVar10 == 0);
  }
  iVar18 = *(int *)(v_p + uVar24 * 4);
  if (iVar18 == 0) {
    puVar9 = v_p + uVar16 * 4 + -8;
    do {
      iVar18 = *(int *)puVar9;
      puVar9 = puVar9 + -4;
      uVar24 = uVar24 - 1;
    } while (iVar18 == 0);
  }
  if (uVar8 < uVar24) {
    if (uVar21 != 0) {
      puVar9 = r_p + uVar21;
      do {
        *r_p = *u_p;
        r_p = r_p + 1;
        u_p = u_p + 1;
      } while (r_p != puVar9);
    }
  }
  else {
    uVar16 = LZCOUNT(iVar18);
    iVar18 = uVar24 * 4;
    uVar21 = (int)((0x20 - uVar16) * 0x4000000) >> 0x1a;
    puVar14 = local_4030 + 1;
    if (uVar24 != 0) {
      if ((int)uVar21 < 0) {
        puVar9 = v_p + iVar18;
        puVar5 = puVar14 + uVar24;
        uVar20 = uVar24;
        do {
          iVar15 = *(int *)puVar9;
          puVar9 = puVar9 + -4;
          uVar20 = uVar20 - 1;
          *puVar5 = iVar15 << (uVar16 & 0x1f);
          puVar5 = puVar5 + -1;
        } while (uVar20 != 0);
      }
      else {
        puVar17 = puVar14 + uVar24;
        puVar5 = (uint *)(v_p + iVar18);
        uVar19 = *puVar5;
        uVar20 = uVar24;
        do {
          puVar5 = puVar5 + -1;
                    /* Unresolved local var: bool is_shl@[???] */
          uVar6 = uVar19 << (uVar16 & 0x1f);
          uVar19 = *puVar5;
          uVar20 = uVar20 - 1;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg14(t6)] */
          *puVar17 = uVar19 >> (uVar21 & 0x1f) | uVar6;
          puVar17 = puVar17 + -1;
        } while (uVar20 != 0);
      }
    }
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg14(t6)] */
    uVar20 = uVar10 >> (uVar21 & 0x1f);
    bVar2 = (int)uVar21 < 0;
    puVar5 = (uint *)&local_202c;
    iVar15 = *(int *)v_p;
    puVar17 = puVar5 + uVar8;
    if (bVar2) {
      uVar20 = 0;
    }
    *(uint *)((int)&local_202c + uVar8 * 4 + 4) = uVar20;
                    /* Unresolved local var: bool is_shl@[???] */
    local_4030[1] = iVar15 << (uVar16 & 0x1f);
    if (uVar8 != 0) {
      puVar7 = (uint *)(u_p + uVar8 * 4);
      uVar20 = uVar8;
      do {
        puVar7 = puVar7 + -1;
        uVar19 = *puVar7;
        uVar20 = uVar20 - 1;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg14(t6)] */
        uVar6 = uVar19 >> (uVar21 & 0x1f);
        if (bVar2) {
          uVar6 = 0;
        }
        *puVar17 = uVar6 | uVar10 << (uVar16 & 0x1f);
        puVar17 = puVar17 + -1;
        uVar10 = uVar19;
      } while (uVar20 != 0);
    }
    puVar17 = puVar5 + uVar24;
    puVar7 = puVar5 + (uVar8 - uVar24);
                    /* Unresolved local var: bool is_shl@[???] */
    local_202c._0_4_ = *(int *)u_p << (uVar16 & 0x1f);
    uVar10 = puVar14[uVar24];
    iVar15 = uVar8 - uVar24;
    do {
      puVar22 = (u64 *)(puVar17 + iVar15);
      uVar4 = *puVar22;
      iVar23 = *(int *)((int)puVar22 + 4);
      uVar25 = __udivdi3(*puVar22,(ulonglong)uVar10);
      lVar3 = (uVar25 & 0xffffffff) * (ulonglong)uVar10;
      uVar8 = (uint)lVar3;
      iVar23 = (iVar23 - ((int)((ulonglong)lVar3 >> 0x20) + (int)(uVar25 >> 0x20) * uVar10)) -
               (uint)((uint)uVar4 < uVar8);
      uVar8 = (uint)uVar4 - uVar8;
      if (uVar24 == 0) {
        do {
          iVar11 = (int)(uVar25 >> 0x20);
          if (iVar11 == 0) break;
          uVar25 = CONCAT44(iVar11 - (uint)((int)uVar25 == 0),(int)uVar25 + -1);
          iVar11 = iVar23 + (uint)(uVar8 + uVar10 < uVar8);
          iVar23 = 0;
          uVar8 = uVar8 + uVar10;
        } while (iVar11 == 0);
      }
      else {
        do {
          iVar11 = (int)(uVar25 >> 0x20);
          if (iVar11 == 0) {
            lVar3 = (uVar25 & 0xffffffff) * (ulonglong)local_4030[uVar24];
            uVar20 = (uint)((ulonglong)lVar3 >> 0x20);
            bVar1 = uVar8 < uVar20;
            if (uVar20 == uVar8) {
              bVar1 = *(uint *)((int)puVar22 + -4) < (uint)lVar3;
            }
            if (!bVar1) break;
          }
          uVar25 = CONCAT44(iVar11 - (uint)((int)uVar25 == 0),(int)uVar25 + -1);
          iVar11 = iVar23 + (uint)(uVar8 + uVar10 < uVar8);
          iVar23 = 0;
          uVar8 = uVar8 + uVar10;
        } while (iVar11 == 0);
      }
      iVar23 = 0;
      iVar11 = uVar24 + 1;
      uVar8 = 0;
      puVar12 = puVar14;
      puVar13 = puVar7;
      do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
        uVar20 = *puVar12;
        puVar12 = puVar12 + 1;
        iVar11 = iVar11 + -1;
        lVar3 = (uVar25 & 0xffffffff) * (ulonglong)uVar20;
        uVar6 = uVar8 + (int)lVar3;
        uVar19 = (int)((ulonglong)lVar3 >> 0x20) + (int)(uVar25 >> 0x20) * uVar20;
        iVar23 = iVar23 + (uint)(uVar6 < uVar8) + (uint)(*puVar13 < uVar6);
        *puVar13 = *puVar13 - uVar6;
        uVar8 = uVar19 + iVar23;
        uVar20 = -iVar23;
        iVar23 = -(((int)uVar20 >> 0x1f) + (uint)(uVar19 < uVar20));
        puVar13 = puVar13 + 1;
      } while (iVar11 != 0);
      uVar20 = *(uint *)((int)puVar22 + 4);
      *(uint *)((int)puVar22 + 4) = uVar20 - uVar8;
      if ((int)-(iVar23 + (uint)(uVar20 < uVar8)) < 0) {
        puVar12 = local_4030;
        iVar23 = uVar24 + 1;
        uVar8 = 0;
        puVar13 = puVar7;
        do {
          puVar12 = puVar12 + 1;
                    /* Unresolved local var: u64 carry2@[???]
                       Unresolved local var: u64 t2@[???] */
          uVar19 = *puVar12;
          iVar23 = iVar23 + -1;
          uVar20 = uVar8 + *puVar13;
          *puVar13 = uVar20 + uVar19;
          puVar13 = puVar13 + 1;
          uVar8 = (uint)(uVar20 < uVar8) + (uint)(uVar20 + uVar19 < uVar20);
        } while (iVar23 != 0);
        *(uint *)((int)puVar22 + 4) = *(int *)((int)puVar22 + 4) + uVar8;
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
    iVar15 = uVar24 + 1;
    puVar14 = (uint *)r_p;
    do {
      puVar5 = puVar5 + 1;
      uVar8 = *puVar5;
      iVar15 = iVar15 + -1;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg9(t1)] */
      uVar10 = uVar8 << (uVar21 & 0x1f);
      if (bVar2) {
        uVar10 = 0;
      }
      *puVar14 = uVar10 | (uint)local_202c >> (uVar16 & 0x1f);
      puVar14 = puVar14 + 1;
      local_202c._0_4_ = uVar8;
    } while (iVar15 != 0);
                    /* Unresolved local var: bool is_shl@[???] */
    *(uint *)(r_p + iVar18) = *puVar17 >> (uVar16 & 0x1f);
  }
  return;
}

