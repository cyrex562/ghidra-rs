
/* WARNING: Removing unreachable block (ram,0x00048288) */
/* WARNING: Removing unreachable block (ram,0x0004828c) */
/* WARNING: Removing unreachable block (ram,0x00048324) */
/* WARNING: Removing unreachable block (ram,0x00048328) */

void __modei5(u8 *r_p,u8 *u_p,u8 *v_p,u8 *t_p,usize bits)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  int iVar6;
  bool bVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  int iVar11;
  ulonglong uVar10;
  ulonglong uVar12;
  longlong lVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  longlong lVar16;
  ulonglong uVar17;
  uint uVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  int iVar23;
  ulonglong uVar21;
  longlong lVar22;
  ulonglong uVar24;
  longlong lVar25;
  longlong lVar26;
  ulonglong uVar27;
  int iVar28;
  ulonglong uVar29;
  ulonglong uVar30;
  bool bVar31;
  byte bVar32;
  byte bVar33;
  ulonglong uVar34;
  longlong lVar35;
  longlong lVar36;
  u64 uVar37;
  undefined1 uStack00000000;
  u64 in_stack_ffffbf88;
  u64 in_stack_ffffbf90;
  
  uVar17 = ZEXT48(t_p);
  uVar10 = ZEXT48(v_p);
  uVar12 = ZEXT48(u_p);
  uVar21 = ZEXT48(r_p);
                    /* Unresolved local var: u16 byte_size@[???] */
  uVar8 = ZEXT48(&uStack00000000);
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar9 = 1;
  }
  else {
    uVar9 = (ulonglong)
            (uint)(1 << (0x20U - (int)LZCOUNT(((uint)(((ulonglong)bits + 7 & 0xffffffff) >> 3) &
                                              0x3fff) - 1 & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar9) {
      uVar9 = 8;
    }
  }
                    /* Unresolved local var: i32 u_sign@[???]
                       Unresolved local var: i32 v_sign@[???] */
  iVar23 = *(int *)u_p;
  uVar30 = (((ulonglong)(bits >> 3) & 0x1fff) - (ulonglong)((bits & 7) == 0)) + uVar9 & -uVar9;
  iVar28 = *(int *)v_p;
  bVar31 = -1 < iVar23;
  bVar32 = bVar31 << 2;
  uVar9 = (uVar30 & 0xffffffff) >> 2 & 0x3fff;
  if ((!bVar31) && ((uVar30 & 0xffff) != 0)) {
    uVar19 = 1;
    uVar24 = uVar9;
    if (uVar9 < 2) {
      uVar24 = 1;
    }
    lVar25 = uVar12 + (uVar30 & 0xfffc);
    lVar26 = uVar17 + (uVar30 & 0xfffc);
    do {
                    /* Unresolved local var: u32 new@[???] */
      lVar25 = lVar25 + -4;
      uVar18 = *(uint *)lVar25;
      lVar26 = lVar26 + -4;
      *(int *)lVar26 = (int)~(ulonglong)uVar18 + (int)uVar19;
      uVar19 = (ulonglong)CARRY8(~(ulonglong)uVar18,uVar19);
      uVar24 = uVar24 - 1;
    } while (uVar24 != 0);
  }
  uVar19 = uVar30 & 0xffff;
  if (iVar28 < 0) {
    uVar24 = uVar17 + uVar19;
    if ((uVar30 & 0xffff) == 0) {
      if (-1 < iVar23) {
        uVar17 = uVar12;
      }
      uVar10 = uVar24;
      goto LAB_00047f80;
    }
    uVar20 = 1;
    uVar34 = uVar9;
    if (uVar9 < 2) {
      uVar34 = 1;
    }
    lVar25 = uVar10 + (uVar30 & 0xfffc);
    lVar26 = uVar17 + (uVar30 & 0xfffc) + uVar19;
    do {
                    /* Unresolved local var: u32 new@[???] */
      lVar25 = lVar25 + -4;
      uVar18 = *(uint *)lVar25;
      lVar26 = lVar26 + -4;
      *(int *)lVar26 = (int)~(ulonglong)uVar18 + (int)uVar20;
      uVar20 = (ulonglong)CARRY8(~(ulonglong)uVar18,uVar20);
      uVar34 = uVar34 - 1;
    } while (uVar34 != 0);
    if (-1 < iVar23) {
      uVar17 = uVar12;
    }
  }
  else {
    if (-1 < iVar23) {
      uVar17 = uVar12;
    }
                    /* Unresolved local var: u32[2048] vn@[???]
                       Unresolved local var: u32[2049] un@[???]
                       Unresolved local var: usize m@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
    uVar24 = uVar10;
    if ((uVar30 & 0xffff) == 0) goto LAB_00047f80;
  }
  lVar25 = uVar21 - 4;
  do {
    *(undefined4 *)(lVar25 + 4) = 0;
    uVar12 = lVar25 + 8;
    uVar10 = uVar24;
    lVar25 = lVar25 + 4;
  } while ((uVar12 & 0xffffffff) != (uVar21 + uVar19 & 0xffffffff));
LAB_00047f80:
  uVar18 = *(uint *)uVar17;
  uVar24 = uVar9 - 1;
  uVar12 = uVar24;
  if (uVar18 == 0) {
    uVar20 = uVar17;
    uVar34 = uVar9;
    do {
      uVar34 = uVar34 - 1;
      if (uVar34 == 0) goto LAB_0004800c;
      uVar18 = *(uint *)((int)uVar20 + 4);
      uVar20 = uVar20 + 4;
      uVar12 = uVar12 - 1;
    } while (uVar18 == 0);
  }
  iVar23 = *(int *)uVar10;
  iVar28 = 0;
  if (iVar23 == 0) {
    uVar20 = uVar10;
    do {
      uVar20 = uVar20 + 4;
      iVar23 = *(int *)uVar20;
      uVar24 = uVar24 - 1;
      iVar28 = iVar28 + 1;
    } while (iVar23 == 0);
  }
  if ((uVar12 & 0xffffffff) < (uVar24 & 0xffffffff)) {
    if (uVar19 < 2) {
      uVar19 = 1;
    }
    lVar25 = uVar17 - 1;
    lVar26 = uVar21 - 1;
    do {
      lVar25 = lVar25 + 1;
      lVar26 = lVar26 + 1;
      *(undefined1 *)lVar26 = *(undefined1 *)lVar25;
      uVar19 = uVar19 - 1;
    } while (uVar19 != 0);
LAB_0004800c:
    if (bVar31) {
      return;
    }
  }
  else {
    uVar21 = 0x20 - LZCOUNT(iVar23);
    uVar4 = (uint)((uVar21 & 0xffffffff) << 0x1a) | (uint)((uVar21 & 0xffffffff) >> 6);
    bVar31 = (uVar24 & 0xffffffff) == 0;
    bVar33 = bVar31 << 1;
    uVar21 = uVar24 & 0x3fffffff;
    uVar3 = (int)uVar4 >> 0x1a;
    iVar23 = (int)LZCOUNT(iVar23);
    uVar4 = (int)uVar4 >> 0x1f;
    if (!bVar31) {
      lVar25 = (uVar8 - 0x4050) + uVar21 * -4 + 0x1ff8;
      lVar26 = (uVar30 & 0xfffc) + uVar21 * -4 + uVar10 + -8;
      uVar10 = uVar24;
      do {
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg22(r22): 0;
                       DW_OP_stack_value] */
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg21(r21)] */
        lVar25 = lVar25 + 4;
        *(uint *)lVar25 =
             *(uint *)((int)lVar26 + 8) >> (uVar3 & 0x3f) & ~uVar4 | *(int *)(lVar26 + 4) << iVar23;
        uVar10 = uVar10 - 1;
        lVar26 = lVar26 + 4;
      } while (uVar10 != 0);
    }
    uVar10 = uVar12 & 0x3fffffff;
    lVar26 = uVar8 - 0x2050;
    lVar25 = lVar26 + uVar10 * -4;
    *(uint *)((int)lVar25 + 0x1ffc) = uVar18 >> (uVar3 & 0x3f) & ~uVar4;
    if ((uVar12 & 0xffffffff) != 0) {
      lVar25 = lVar25 + 0x1ffc;
      lVar13 = (uVar30 & 0xfffc) + uVar10 * -4 + uVar17 + -8;
      uVar17 = uVar12;
      do {
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg22(r22): 0;
                       DW_OP_stack_value] */
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg21(r21)] */
        lVar25 = lVar25 + 4;
        *(uint *)lVar25 =
             *(uint *)((int)lVar13 + 8) >> (uVar3 & 0x3f) & ~uVar4 | *(int *)(lVar13 + 4) << iVar23;
        uVar17 = uVar17 - 1;
        lVar13 = lVar13 + 4;
      } while (uVar17 != 0);
    }
    iVar5 = (int)(uVar8 - 0x4050) + (int)uVar21 * -4;
    uVar18 = *(uint *)(iVar5 + 0x1ffc);
    uVar19 = (ulonglong)uVar18;
    uVar12 = uVar12 - uVar24;
    uVar17 = 0;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg22(r22): 0;
                       DW_OP_stack_value] */
    lVar25 = uVar24 + 1;
    do {
      iVar6 = (int)lVar26 + ((int)uVar12 + (int)uVar24 & 0x3fffffffU) * -4;
      uVar29 = (ulonglong)*(uint *)(iVar6 + 0x2000);
      uVar1 = *(uint *)(iVar6 + 0x1ffc);
      uVar20 = (ulonglong)uVar1;
      uVar34 = uVar29;
      uVar37 = __udivdi3(in_stack_ffffbf88,in_stack_ffffbf90);
      iVar11 = (int)(uVar37 >> 0x20);
      uVar20 = CONCAT44((int)(uVar20 >> 0x20),iVar11);
      uVar34 = CONCAT44((int)(uVar34 >> 0x20),(int)uVar37);
      uVar14 = (longlong)(int)uVar37 * (longlong)(int)uVar18;
      uVar15 = uVar29 - uVar14;
      uVar14 = (ulonglong)uVar1 -
               (((uVar37 & 0xffffffff) * uVar19 >> 0x20) + (longlong)iVar11 * (longlong)(int)uVar18
               + (ulonglong)(uVar29 < uVar14));
      if ((bool)(bVar33 >> 1 & 1)) {
        do {
          bVar31 = true;
          if ((uVar34 & 0xffffffff) < 0x100000000) {
            if ((uVar20 & 0xffffffff) == 0) goto LAB_000482c8;
LAB_000482e0:
            if ((int)uVar20 == 0) break;
          }
          else {
            bVar31 = false;
            if ((uVar20 & 0xffffffff) != 0) goto LAB_000482e0;
LAB_000482c8:
            if (bVar31) break;
          }
          bVar31 = uVar34 != 0;
          uVar34 = uVar34 - 1;
          uVar20 = (uVar20 - 1) + (ulonglong)bVar31;
          bVar31 = CARRY8(uVar15,uVar19);
          uVar15 = uVar15 + uVar19;
          uVar14 = uVar14 + bVar31;
        } while ((uVar14 & 0xffffffff) == 0);
      }
      else {
        do {
          bVar31 = true;
          if ((uVar34 & 0xffffffff) < 0x100000000) {
            bVar31 = false;
            lVar13 = -(ulonglong)(uVar20 == 0) - (uVar20 - 1);
            if ((uVar20 & 0xffffffff) != 0) goto LAB_000481e0;
LAB_000481c0:
            if (!bVar31) {
LAB_000481ec:
              uVar1 = *(uint *)(iVar5 + 0x2000);
              uVar29 = ((uVar34 & 0xffffffff) * (ulonglong)uVar1 >> 0x20) +
                       (longlong)(int)uVar20 * (longlong)(int)uVar1 & 0xffffffff;
              bVar31 = true;
              bVar7 = true;
              if ((uVar15 & 0xffffffff) < uVar29) {
                bVar7 = false;
                if (*(uint *)(iVar6 + 0x2004) < (int)uVar34 * uVar1) goto LAB_00048240;
              }
              else if (*(uint *)(iVar6 + 0x2004) < (int)uVar34 * uVar1) {
LAB_00048240:
                bVar31 = false;
              }
              if (uVar29 == (uVar15 & 0xffffffff)) {
                if (bVar31) break;
              }
              else if (bVar7) break;
            }
          }
          else {
            lVar13 = -(ulonglong)(uVar20 == 0) - (uVar20 - 1);
            if ((uVar20 & 0xffffffff) == 0) goto LAB_000481c0;
LAB_000481e0:
            if ((uVar20 + lVar13 & 0xffffffff) == 0) goto LAB_000481ec;
          }
          bVar31 = uVar34 != 0;
          uVar34 = uVar34 - 1;
          uVar20 = (uVar20 - 1) + (ulonglong)bVar31;
          bVar31 = CARRY8(uVar15,uVar19);
          uVar15 = uVar15 + uVar19;
          uVar14 = uVar14 + bVar31;
        } while ((uVar14 & 0xffffffff) == 0);
      }
      lVar22 = 0;
      lVar16 = lVar26 + (ulonglong)((int)uVar21 * 4 + (int)uVar10 * -4 + 0x2004) +
                        (uVar17 & 0x3fffffff) * 4;
      uVar14 = 0;
      lVar13 = uVar8 - 0x2050;
      lVar36 = lVar16;
      lVar35 = lVar25;
      do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
        lVar13 = lVar13 + -4;
        uVar1 = *(uint *)lVar13;
        lVar36 = lVar36 + -4;
        uVar2 = *(uint *)lVar36;
        uVar27 = ((uVar34 & 0xffffffff) * (ulonglong)uVar1 >> 0x20) +
                 (longlong)(int)uVar20 * (longlong)(int)uVar1;
        uVar29 = (longlong)(int)uVar34 * (longlong)(int)uVar1;
        uVar15 = uVar14 + uVar29;
        lVar22 = (ulonglong)(uVar2 < uVar15) + lVar22 + (ulonglong)CARRY8(uVar14,uVar29);
        uVar29 = -lVar22;
        *(uint *)lVar36 = uVar2 - (int)uVar15;
        uVar14 = uVar27 + lVar22;
        lVar22 = -((ulonglong)(uVar27 < uVar29) + (longlong)((int)uVar29 >> 0x1f));
        lVar35 = lVar35 + -1;
      } while (lVar35 != 0);
      uVar1 = *(uint *)(iVar6 + 0x1ffc);
      *(uint *)(iVar6 + 0x1ffc) = uVar1 - (int)uVar14;
      if ((longlong)-((ulonglong)(uVar1 < uVar14) + lVar22) < 0) {
        uVar20 = 0;
                    /* Unresolved local var: u64 carry2@[???] */
        lVar13 = uVar8 - 0x2050;
        lVar36 = lVar25;
        do {
                    /* Unresolved local var: u64 t2@[???] */
          lVar16 = lVar16 + -4;
          uVar14 = (ulonglong)*(uint *)lVar16;
          lVar13 = lVar13 + -4;
          uVar34 = uVar20 + uVar14;
          uVar20 = (ulonglong)CARRY8(uVar20,uVar14) +
                   (ulonglong)CARRY8(uVar34,(ulonglong)*(uint *)lVar13);
          *(uint *)lVar16 = (int)uVar34 + *(uint *)lVar13;
          lVar36 = lVar36 + -1;
        } while (lVar36 != 0);
        *(int *)(iVar6 + 0x1ffc) = *(int *)(iVar6 + 0x1ffc) + (int)uVar20;
      }
                    /* Unresolved local var: u64 uu@[???]
                       Unresolved local var: u64 qhat@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: i64 carry@[???]
                       Unresolved local var: i64 t@[???] */
      uVar20 = uVar12 & 0xffffffff;
      uVar12 = uVar12 - 1;
      uVar17 = uVar17 + 1;
    } while (uVar20 != 0);
    lVar13 = ZEXT48(r_p) + (uVar30 & 0xfffc);
    lVar36 = uVar8 - 0x4c;
    do {
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg22(r22): 0;
                       DW_OP_stack_value] */
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg21(r21)] */
      lVar13 = lVar13 + -4;
      *(uint *)lVar13 =
           *(int *)((int)lVar36 + -8) << (uVar3 & 0x3f) & ~uVar4 | *(uint *)(lVar36 + -4) >> iVar23;
      lVar25 = lVar25 + -1;
      lVar36 = lVar36 + -4;
    } while (lVar25 != 0);
    uVar30 = uVar30 & 0xffffffff;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg22(r22): 0;
                       DW_OP_stack_value] */
    *(uint *)(r_p + iVar28 * 4) =
         *(uint *)((int)lVar26 + (int)((-uVar24 & 0xffffffff) << 2) + 0x2000) >> iVar23;
    if ((bool)(bVar32 >> 2 & 1)) {
      return;
    }
  }
                    /* Unresolved local var: u1 ov@[???] */
  uVar10 = 1;
  if (uVar9 < 2) {
    uVar9 = 1;
  }
  lVar25 = ZEXT48(r_p) + (uVar30 & 0xfffc);
  do {
                    /* Unresolved local var: u32 new@[???] */
    lVar25 = lVar25 + -4;
    uVar17 = ~(ulonglong)*(uint *)lVar25;
    iVar23 = (int)uVar10;
    uVar10 = (ulonglong)CARRY8(uVar17,uVar10);
    *(uint *)lVar25 = (int)uVar17 + iVar23;
    uVar9 = uVar9 - 1;
  } while (uVar9 != 0);
  return;
}

