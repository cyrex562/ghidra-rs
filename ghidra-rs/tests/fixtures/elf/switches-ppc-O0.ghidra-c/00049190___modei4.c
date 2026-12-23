
/* WARNING: Removing unreachable block (ram,0x0004963c) */
/* WARNING: Removing unreachable block (ram,0x00049640) */
/* WARNING: Removing unreachable block (ram,0x000496d8) */
/* WARNING: Removing unreachable block (ram,0x000496dc) */

void __modei4(u8 *r_p,u8 *u_p,u8 *v_p,usize bits)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  int iVar6;
  bool bVar7;
  ulonglong uVar8;
  int iVar10;
  ulonglong uVar9;
  longlong lVar11;
  longlong lVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  longlong lVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  longlong lVar19;
  uint uVar20;
  int iVar22;
  longlong lVar21;
  ulonglong uVar23;
  ulonglong uVar24;
  ulonglong uVar25;
  int iVar26;
  ulonglong uVar27;
  ulonglong uVar28;
  bool bVar29;
  byte bVar30;
  byte bVar31;
  ulonglong uVar32;
  ulonglong uVar33;
  ulonglong uVar34;
  longlong lVar35;
  longlong lVar36;
  u64 uVar37;
  undefined1 uStack00000000;
  u64 in_stack_ffffbf88;
  u64 in_stack_ffffbf90;
  
  uVar33 = ZEXT48(v_p);
  uVar34 = ZEXT48(u_p);
  uVar17 = ZEXT48(r_p);
                    /* Unresolved local var: u16 byte_size@[???] */
  uVar9 = ZEXT48(&uStack00000000);
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar8 = 1;
  }
  else {
    uVar8 = (ulonglong)
            (uint)(1 << (0x20U - (int)LZCOUNT(((uint)(((ulonglong)bits + 7 & 0xffffffff) >> 3) &
                                              0x3fff) - 1 & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar8) {
      uVar8 = 8;
    }
  }
                    /* Unresolved local var: i32 u_sign@[???]
                       Unresolved local var: i32 v_sign@[???] */
  uVar28 = (((ulonglong)(bits >> 3) & 0x1fff) - (ulonglong)((bits & 7) == 0)) + uVar8 & -uVar8;
  iVar22 = *(int *)v_p;
  bVar29 = -1 < *(int *)u_p;
  bVar30 = bVar29 << 2;
  uVar8 = (uVar28 & 0xffffffff) >> 2 & 0x3fff;
  if ((!bVar29) && ((uVar28 & 0xffff) != 0)) {
                    /* Unresolved local var: u1 ov@[???] */
    uVar16 = 1;
    uVar18 = uVar8;
    if (uVar8 < 2) {
      uVar18 = 1;
    }
    lVar19 = uVar34 + (uVar28 & 0xfffc);
    do {
                    /* Unresolved local var: u32 new@[???] */
      lVar19 = lVar19 + -4;
      uVar23 = ~(ulonglong)*(uint *)lVar19;
      iVar26 = (int)uVar16;
      uVar16 = (ulonglong)CARRY8(uVar23,uVar16);
      *(uint *)lVar19 = (int)uVar23 + iVar26;
      uVar18 = uVar18 - 1;
    } while (uVar18 != 0);
  }
  uVar16 = uVar28 & 0xffff;
  if ((iVar22 < 0) && ((uVar28 & 0xffff) != 0)) {
                    /* Unresolved local var: u1 ov@[???] */
    uVar18 = 1;
    uVar23 = uVar8;
    if (uVar8 < 2) {
      uVar23 = 1;
    }
    lVar19 = uVar33 + (uVar28 & 0xfffc);
    do {
                    /* Unresolved local var: u32 new@[???] */
      lVar19 = lVar19 + -4;
      uVar24 = ~(ulonglong)*(uint *)lVar19;
      iVar22 = (int)uVar18;
      uVar18 = (ulonglong)CARRY8(uVar24,uVar18);
      *(uint *)lVar19 = (int)uVar24 + iVar22;
      uVar23 = uVar23 - 1;
    } while (uVar23 != 0);
  }
  else {
                    /* Unresolved local var: u32[2048] vn@[???]
                       Unresolved local var: u32[2049] un@[???]
                       Unresolved local var: usize m@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
    if ((uVar28 & 0xffff) == 0) goto LAB_00049334;
  }
  lVar19 = uVar17 - 4;
  do {
    *(undefined4 *)(lVar19 + 4) = 0;
    uVar18 = lVar19 + 8;
    lVar19 = lVar19 + 4;
  } while ((uVar18 & 0xffffffff) != (uVar17 + uVar16 & 0xffffffff));
LAB_00049334:
  uVar20 = *(uint *)u_p;
  uVar23 = uVar8 - 1;
  uVar18 = uVar23;
  if (uVar20 == 0) {
    uVar24 = uVar34;
    uVar32 = uVar8;
    do {
      uVar32 = uVar32 - 1;
      if (uVar32 == 0) goto LAB_000493c0;
      uVar20 = *(uint *)((int)uVar24 + 4);
      uVar24 = uVar24 + 4;
      uVar18 = uVar18 - 1;
    } while (uVar20 == 0);
  }
  iVar22 = *(int *)v_p;
  iVar26 = 0;
  if (iVar22 == 0) {
    uVar24 = uVar33;
    do {
      uVar24 = uVar24 + 4;
      iVar22 = *(int *)uVar24;
      uVar23 = uVar23 - 1;
      iVar26 = iVar26 + 1;
    } while (iVar22 == 0);
  }
  if ((uVar18 & 0xffffffff) < (uVar23 & 0xffffffff)) {
    if (uVar16 < 2) {
      uVar16 = 1;
    }
    lVar19 = uVar34 - 1;
    lVar11 = uVar17 - 1;
    do {
      lVar19 = lVar19 + 1;
      lVar11 = lVar11 + 1;
      *(undefined1 *)lVar11 = *(undefined1 *)lVar19;
      uVar16 = uVar16 - 1;
    } while (uVar16 != 0);
LAB_000493c0:
    if (bVar29) {
      return;
    }
  }
  else {
    uVar17 = 0x20 - LZCOUNT(iVar22);
    uVar4 = (uint)((uVar17 & 0xffffffff) << 0x1a) | (uint)((uVar17 & 0xffffffff) >> 6);
    bVar29 = (uVar23 & 0xffffffff) == 0;
    bVar31 = bVar29 << 1;
    uVar17 = uVar23 & 0x3fffffff;
    uVar3 = (int)uVar4 >> 0x1a;
    iVar22 = (int)LZCOUNT(iVar22);
    uVar4 = (int)uVar4 >> 0x1f;
    if (!bVar29) {
      lVar19 = (uVar9 - 0x4050) + uVar17 * -4 + 0x1ff8;
      lVar11 = (uVar28 & 0xfffc) + uVar17 * -4 + uVar33 + -8;
      uVar33 = uVar23;
      do {
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg22(r22): 0;
                       DW_OP_stack_value] */
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg21(r21)] */
        lVar19 = lVar19 + 4;
        *(uint *)lVar19 =
             *(uint *)((int)lVar11 + 8) >> (uVar3 & 0x3f) & ~uVar4 | *(int *)(lVar11 + 4) << iVar22;
        uVar33 = uVar33 - 1;
        lVar11 = lVar11 + 4;
      } while (uVar33 != 0);
    }
    uVar33 = uVar18 & 0x3fffffff;
    lVar11 = uVar9 - 0x2050;
    lVar19 = lVar11 + uVar33 * -4;
    *(uint *)((int)lVar19 + 0x1ffc) = uVar20 >> (uVar3 & 0x3f) & ~uVar4;
    if ((uVar18 & 0xffffffff) != 0) {
      lVar19 = lVar19 + 0x1ffc;
      lVar12 = (uVar28 & 0xfffc) + uVar33 * -4 + uVar34 + -8;
      uVar34 = uVar18;
      do {
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg22(r22): 0;
                       DW_OP_stack_value] */
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg21(r21)] */
        lVar19 = lVar19 + 4;
        *(uint *)lVar19 =
             *(uint *)((int)lVar12 + 8) >> (uVar3 & 0x3f) & ~uVar4 | *(int *)(lVar12 + 4) << iVar22;
        uVar34 = uVar34 - 1;
        lVar12 = lVar12 + 4;
      } while (uVar34 != 0);
    }
    iVar5 = (int)(uVar9 - 0x4050) + (int)uVar17 * -4;
    uVar18 = uVar18 - uVar23;
    uVar20 = *(uint *)(iVar5 + 0x1ffc);
    uVar16 = (ulonglong)uVar20;
    uVar34 = 0;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg22(r22): 0;
                       DW_OP_stack_value] */
    lVar19 = uVar23 + 1;
    do {
      iVar6 = (int)lVar11 + ((int)uVar18 + (int)uVar23 & 0x3fffffffU) * -4;
      uVar27 = (ulonglong)*(uint *)(iVar6 + 0x2000);
      uVar1 = *(uint *)(iVar6 + 0x1ffc);
      uVar24 = (ulonglong)uVar1;
      uVar32 = uVar27;
      uVar37 = __udivdi3(in_stack_ffffbf88,in_stack_ffffbf90);
      iVar10 = (int)(uVar37 >> 0x20);
      uVar24 = CONCAT44((int)(uVar24 >> 0x20),iVar10);
      uVar32 = CONCAT44((int)(uVar32 >> 0x20),(int)uVar37);
      uVar13 = (longlong)(int)uVar37 * (longlong)(int)uVar20;
      uVar14 = uVar27 - uVar13;
      uVar13 = (ulonglong)uVar1 -
               (((uVar37 & 0xffffffff) * uVar16 >> 0x20) + (longlong)iVar10 * (longlong)(int)uVar20
               + (ulonglong)(uVar27 < uVar13));
      if ((bool)(bVar31 >> 1 & 1)) {
        do {
          bVar29 = true;
          if ((uVar32 & 0xffffffff) < 0x100000000) {
            if ((uVar24 & 0xffffffff) != 0) goto LAB_00049694;
LAB_0004967c:
            if (bVar29) break;
          }
          else {
            bVar29 = false;
            if ((uVar24 & 0xffffffff) == 0) goto LAB_0004967c;
LAB_00049694:
            if ((int)uVar24 == 0) break;
          }
          bVar29 = uVar32 != 0;
          uVar32 = uVar32 - 1;
          uVar24 = (uVar24 - 1) + (ulonglong)bVar29;
          bVar29 = CARRY8(uVar14,uVar16);
          uVar14 = uVar14 + uVar16;
          uVar13 = uVar13 + bVar29;
        } while ((uVar13 & 0xffffffff) == 0);
      }
      else {
        do {
          bVar29 = true;
          if ((uVar32 & 0xffffffff) < 0x100000000) {
            bVar29 = false;
            lVar12 = -(ulonglong)(uVar24 == 0) - (uVar24 - 1);
            if ((uVar24 & 0xffffffff) == 0) goto LAB_00049574;
LAB_00049594:
            if ((uVar24 + lVar12 & 0xffffffff) == 0) {
LAB_000495a0:
              uVar1 = *(uint *)(iVar5 + 0x2000);
              uVar27 = ((uVar32 & 0xffffffff) * (ulonglong)uVar1 >> 0x20) +
                       (longlong)(int)uVar24 * (longlong)(int)uVar1 & 0xffffffff;
              bVar29 = true;
              bVar7 = true;
              if ((uVar14 & 0xffffffff) < uVar27) {
                bVar7 = false;
                if (*(uint *)(iVar6 + 0x2004) < (int)uVar32 * uVar1) goto LAB_000495f4;
              }
              else if (*(uint *)(iVar6 + 0x2004) < (int)uVar32 * uVar1) {
LAB_000495f4:
                bVar29 = false;
              }
              if (uVar27 == (uVar14 & 0xffffffff)) {
                if (bVar29) break;
              }
              else if (bVar7) break;
            }
          }
          else {
            lVar12 = -(ulonglong)(uVar24 == 0) - (uVar24 - 1);
            if ((uVar24 & 0xffffffff) != 0) goto LAB_00049594;
LAB_00049574:
            if (!bVar29) goto LAB_000495a0;
          }
          bVar29 = uVar32 != 0;
          uVar32 = uVar32 - 1;
          uVar24 = (uVar24 - 1) + (ulonglong)bVar29;
          bVar29 = CARRY8(uVar14,uVar16);
          uVar14 = uVar14 + uVar16;
          uVar13 = uVar13 + bVar29;
        } while ((uVar13 & 0xffffffff) == 0);
      }
      lVar21 = 0;
      lVar15 = lVar11 + (ulonglong)((int)uVar17 * 4 + (int)uVar33 * -4 + 0x2004) +
                        (uVar34 & 0x3fffffff) * 4;
      uVar13 = 0;
      lVar12 = uVar9 - 0x2050;
      lVar36 = lVar15;
      lVar35 = lVar19;
      do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
        lVar12 = lVar12 + -4;
        uVar1 = *(uint *)lVar12;
        lVar36 = lVar36 + -4;
        uVar2 = *(uint *)lVar36;
        uVar25 = ((uVar32 & 0xffffffff) * (ulonglong)uVar1 >> 0x20) +
                 (longlong)(int)uVar24 * (longlong)(int)uVar1;
        uVar27 = (longlong)(int)uVar32 * (longlong)(int)uVar1;
        uVar14 = uVar13 + uVar27;
        lVar21 = (ulonglong)(uVar2 < uVar14) + lVar21 + (ulonglong)CARRY8(uVar13,uVar27);
        uVar27 = -lVar21;
        *(uint *)lVar36 = uVar2 - (int)uVar14;
        uVar13 = uVar25 + lVar21;
        lVar21 = -((ulonglong)(uVar25 < uVar27) + (longlong)((int)uVar27 >> 0x1f));
        lVar35 = lVar35 + -1;
      } while (lVar35 != 0);
      uVar1 = *(uint *)(iVar6 + 0x1ffc);
      *(uint *)(iVar6 + 0x1ffc) = uVar1 - (int)uVar13;
      if ((longlong)-((ulonglong)(uVar1 < uVar13) + lVar21) < 0) {
        uVar24 = 0;
                    /* Unresolved local var: u64 carry2@[???] */
        lVar12 = uVar9 - 0x2050;
        lVar36 = lVar19;
        do {
                    /* Unresolved local var: u64 t2@[???] */
          lVar15 = lVar15 + -4;
          uVar13 = (ulonglong)*(uint *)lVar15;
          lVar12 = lVar12 + -4;
          uVar32 = uVar24 + uVar13;
          uVar24 = (ulonglong)CARRY8(uVar24,uVar13) +
                   (ulonglong)CARRY8(uVar32,(ulonglong)*(uint *)lVar12);
          *(uint *)lVar15 = (int)uVar32 + *(uint *)lVar12;
          lVar36 = lVar36 + -1;
        } while (lVar36 != 0);
        *(int *)(iVar6 + 0x1ffc) = *(int *)(iVar6 + 0x1ffc) + (int)uVar24;
      }
                    /* Unresolved local var: u64 uu@[???]
                       Unresolved local var: u64 qhat@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: i64 carry@[???]
                       Unresolved local var: i64 t@[???] */
      uVar24 = uVar18 & 0xffffffff;
      uVar18 = uVar18 - 1;
      uVar34 = uVar34 + 1;
    } while (uVar24 != 0);
    lVar12 = ZEXT48(r_p) + (uVar28 & 0xfffc);
    lVar36 = uVar9 - 0x4c;
    do {
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg22(r22): 0;
                       DW_OP_stack_value] */
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg21(r21)] */
      lVar12 = lVar12 + -4;
      *(uint *)lVar12 =
           *(int *)((int)lVar36 + -8) << (uVar3 & 0x3f) & ~uVar4 | *(uint *)(lVar36 + -4) >> iVar22;
      lVar19 = lVar19 + -1;
      lVar36 = lVar36 + -4;
    } while (lVar19 != 0);
    uVar28 = uVar28 & 0xffffffff;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg22(r22): 0;
                       DW_OP_stack_value] */
    *(uint *)(r_p + iVar26 * 4) =
         *(uint *)((int)lVar11 + (int)((-uVar23 & 0xffffffff) << 2) + 0x2000) >> iVar22;
    if ((bool)(bVar30 >> 2 & 1)) {
      return;
    }
  }
                    /* Unresolved local var: u1 ov@[???] */
  uVar9 = 1;
  if (uVar8 < 2) {
    uVar8 = 1;
  }
  lVar19 = ZEXT48(r_p) + (uVar28 & 0xfffc);
  do {
                    /* Unresolved local var: u32 new@[???] */
    lVar19 = lVar19 + -4;
    uVar17 = ~(ulonglong)*(uint *)lVar19;
    iVar22 = (int)uVar9;
    uVar9 = (ulonglong)CARRY8(uVar17,uVar9);
    *(uint *)lVar19 = (int)uVar17 + iVar22;
    uVar8 = uVar8 - 1;
  } while (uVar8 != 0);
  return;
}

