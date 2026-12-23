
/* WARNING: Removing unreachable block (ram,0x00048ff4) */
/* WARNING: Removing unreachable block (ram,0x00048ff8) */
/* WARNING: Removing unreachable block (ram,0x00049090) */
/* WARNING: Removing unreachable block (ram,0x00049094) */
/* WARNING: Removing unreachable block (ram,0x00048cf8) */
/* WARNING: Removing unreachable block (ram,0x00048d04) */
/* WARNING: Removing unreachable block (ram,0x00048d08) */
/* WARNING: Removing unreachable block (ram,0x00048d1c) */
/* WARNING: Restarted to delay deadcode elimination for space: stack */

void __divei5(u8 *q_p,u8 *u_p,u8 *v_p,u8 *t_p,usize bits)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  bool bVar4;
  int iVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  int iVar9;
  int iVar11;
  ulonglong uVar10;
  ulonglong uVar12;
  ulonglong uVar13;
  longlong lVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  longlong lVar17;
  uint uVar19;
  longlong lVar18;
  longlong lVar20;
  ulonglong uVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  ulonglong uVar24;
  bool bVar25;
  byte bVar26;
  ulonglong uVar27;
  ulonglong uVar28;
  longlong lVar29;
  longlong lVar30;
  u64 uVar31;
  undefined1 uStack00000000;
  u64 in_stack_ffffbf98;
  undefined4 in_stack_ffffbfa0;
  
  uVar28 = ZEXT48(t_p);
  uVar27 = ZEXT48(v_p);
  uVar8 = ZEXT48(u_p);
                    /* Unresolved local var: u16 byte_size@[???] */
  uVar6 = ZEXT48(&uStack00000000);
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar7 = 1;
  }
  else {
    uVar7 = (ulonglong)
            (uint)(1 << (0x20U - (int)LZCOUNT(((uint)(((ulonglong)bits + 7 & 0xffffffff) >> 3) &
                                              0x3fff) - 1 & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar7) {
      uVar7 = 8;
    }
  }
                    /* Unresolved local var: i32 u_sign@[???]
                       Unresolved local var: i32 v_sign@[???] */
  iVar11 = *(int *)u_p;
  iVar1 = *(int *)v_p;
  uVar23 = (((ulonglong)(bits >> 3) & 0x1fff) - (ulonglong)((bits & 7) == 0)) + uVar7 & -uVar7;
  uVar7 = uVar23 & 0xffff;
  uVar22 = (uVar23 & 0xffffffff) >> 2 & 0x3fff;
  if ((iVar11 < 0) && (uVar7 != 0)) {
    uVar15 = 1;
    uVar16 = uVar22;
    if (uVar22 < 2) {
      uVar16 = 1;
    }
    lVar17 = uVar8 + (uVar23 & 0xfffc);
    lVar20 = uVar28 + (uVar23 & 0xfffc);
    do {
                    /* Unresolved local var: u32 new@[???] */
      lVar17 = lVar17 + -4;
      uVar19 = *(uint *)lVar17;
      lVar20 = lVar20 + -4;
      *(int *)lVar20 = (int)~(ulonglong)uVar19 + (int)uVar15;
      uVar15 = (ulonglong)CARRY8(~(ulonglong)uVar19,uVar15);
      uVar16 = uVar16 - 1;
    } while (uVar16 != 0);
  }
  if (iVar1 < 0) {
    uVar15 = uVar28 + uVar7;
    if (uVar7 == 0) {
      if (-1 < iVar11) {
        uVar28 = uVar8;
      }
      uVar27 = uVar15;
      goto LAB_00048c80;
    }
    uVar16 = 1;
    uVar10 = uVar22;
    if (uVar22 < 2) {
      uVar10 = 1;
    }
    lVar17 = uVar27 + (uVar23 & 0xfffc);
    lVar20 = uVar28 + (uVar23 & 0xfffc) + uVar7;
    do {
                    /* Unresolved local var: u32 new@[???] */
      lVar17 = lVar17 + -4;
      uVar19 = *(uint *)lVar17;
      lVar20 = lVar20 + -4;
      *(int *)lVar20 = (int)~(ulonglong)uVar19 + (int)uVar16;
      uVar16 = (ulonglong)CARRY8(~(ulonglong)uVar19,uVar16);
      uVar10 = uVar10 - 1;
    } while (uVar10 != 0);
    if (-1 < iVar11) {
      uVar28 = uVar8;
    }
  }
  else {
    if (-1 < iVar11) {
      uVar28 = uVar8;
    }
                    /* Unresolved local var: u32[2048] vn@[???]
                       Unresolved local var: u32[2049] un@[???]
                       Unresolved local var: usize m@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
    uVar15 = uVar27;
    if (uVar7 == 0) goto LAB_00048c80;
  }
  lVar17 = ZEXT48(q_p) - 4;
  do {
    *(undefined4 *)(lVar17 + 4) = 0;
    uVar8 = lVar17 + 8;
    lVar17 = lVar17 + 4;
    uVar27 = uVar15;
  } while ((uVar8 & 0xffffffff) != (ZEXT48(q_p) + uVar7 & 0xffffffff));
LAB_00048c80:
  uVar19 = *(uint *)uVar28;
  uVar7 = uVar22 - 1;
  uVar8 = uVar7;
  if (uVar19 == 0) {
    uVar15 = uVar28;
    uVar16 = uVar22;
    do {
      uVar16 = uVar16 - 1;
      if (uVar16 == 0) {
        return;
      }
      uVar19 = *(uint *)((int)uVar15 + 4);
      uVar15 = uVar15 + 4;
      uVar8 = uVar8 - 1;
    } while (uVar19 == 0);
  }
  iVar11 = *(int *)uVar27;
  if (iVar11 == 0) {
    uVar15 = uVar27;
    do {
      uVar15 = uVar15 + 4;
      iVar11 = *(int *)uVar15;
      uVar7 = uVar7 - 1;
    } while (iVar11 == 0);
  }
  if ((uVar7 & 0xffffffff) <= (uVar8 & 0xffffffff)) {
    uVar15 = 0x20 - LZCOUNT(iVar11);
    uVar3 = (uint)((uVar15 & 0xffffffff) << 0x1a) | (uint)((uVar15 & 0xffffffff) >> 6);
    bVar25 = (uVar7 & 0xffffffff) == 0;
    bVar26 = bVar25 << 1;
    uVar15 = uVar7 & 0x3fffffff;
    uVar2 = (int)uVar3 >> 0x1a;
    iVar11 = (int)LZCOUNT(iVar11);
    uVar3 = (int)uVar3 >> 0x1f;
    if (!bVar25) {
      lVar17 = (uVar6 - 0x4050) + uVar15 * -4 + 0x1ff8;
      lVar20 = (uVar23 & 0xfffc) + uVar15 * -4 + uVar27 + -8;
      uVar27 = uVar7;
      do {
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg4(r4): 0;
                       DW_OP_stack_value] */
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg10(r10)] */
        lVar17 = lVar17 + 4;
        *(uint *)lVar17 =
             *(uint *)((int)lVar20 + 8) >> (uVar2 & 0x3f) & ~uVar3 | *(int *)(lVar20 + 4) << iVar11;
        uVar27 = uVar27 - 1;
        lVar20 = lVar20 + 4;
      } while (uVar27 != 0);
    }
    uVar27 = uVar8 & 0x3fffffff;
    lVar20 = uVar6 - 0x2050;
    lVar17 = lVar20 + uVar27 * -4;
    *(uint *)((int)lVar17 + 0x1ffc) = uVar19 >> (uVar2 & 0x3f) & ~uVar3;
    if ((uVar8 & 0xffffffff) != 0) {
      lVar17 = lVar17 + 0x1ffc;
      lVar30 = (uVar23 & 0xfffc) + uVar27 * -4 + uVar28 + -8;
      uVar28 = uVar8;
      do {
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg4(r4): 0;
                       DW_OP_stack_value] */
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg10(r10)] */
        lVar17 = lVar17 + 4;
        *(uint *)lVar17 =
             *(uint *)((int)lVar30 + 8) >> (uVar2 & 0x3f) & ~uVar3 | *(int *)(lVar30 + 4) << iVar11;
        uVar28 = uVar28 - 1;
        lVar30 = lVar30 + 4;
      } while (uVar28 != 0);
    }
    uVar8 = uVar8 - uVar7;
    iVar11 = (int)(uVar6 - 0x4050) - (int)(uVar15 * 4);
    uVar19 = *(uint *)(iVar11 + 0x1ffc);
    uVar23 = (ulonglong)uVar19;
    uVar28 = 0;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg4(r4): 0;
                       DW_OP_stack_value] */
    do {
      iVar1 = (int)lVar20 + ((int)uVar8 + (int)uVar7 & 0x3fffffffU) * -4;
      uVar24 = (ulonglong)*(uint *)(iVar1 + 0x2000);
      uVar2 = *(uint *)(iVar1 + 0x1ffc);
      uVar16 = (ulonglong)uVar2;
      uVar10 = uVar24;
      uVar31 = __udivdi3(in_stack_ffffbf98,CONCAT44(in_stack_ffffbfa0,q_p));
      iVar9 = (int)(uVar31 >> 0x20);
      uVar16 = CONCAT44((int)(uVar16 >> 0x20),iVar9);
      uVar10 = CONCAT44((int)(uVar10 >> 0x20),(int)uVar31);
      uVar12 = (longlong)(int)uVar31 * (longlong)(int)uVar19;
      uVar13 = uVar24 - uVar12;
      uVar12 = (ulonglong)uVar2 -
               (((uVar31 & 0xffffffff) * uVar23 >> 0x20) + (longlong)iVar9 * (longlong)(int)uVar19 +
               (ulonglong)(uVar24 < uVar12));
      if ((bool)(bVar26 >> 1 & 1)) {
        do {
          bVar25 = true;
          if ((uVar10 & 0xffffffff) < 0x100000000) {
            if ((uVar16 & 0xffffffff) == 0) goto LAB_00049034;
LAB_0004904c:
            if ((int)uVar16 == 0) break;
          }
          else {
            bVar25 = false;
            if ((uVar16 & 0xffffffff) != 0) goto LAB_0004904c;
LAB_00049034:
            if (bVar25) break;
          }
          bVar25 = uVar10 != 0;
          uVar10 = uVar10 - 1;
          uVar16 = (uVar16 - 1) + (ulonglong)bVar25;
          bVar25 = CARRY8(uVar13,uVar23);
          uVar13 = uVar13 + uVar23;
          uVar12 = uVar12 + bVar25;
        } while ((uVar12 & 0xffffffff) == 0);
      }
      else {
        do {
          bVar25 = true;
          if ((uVar10 & 0xffffffff) < 0x100000000) {
            bVar25 = false;
            lVar17 = -(ulonglong)(uVar16 == 0) - (uVar16 - 1);
            if ((uVar16 & 0xffffffff) != 0) goto LAB_00048f4c;
LAB_00048f2c:
            if (!bVar25) {
LAB_00048f58:
              uVar2 = *(uint *)(iVar11 + 0x2000);
              uVar24 = ((uVar10 & 0xffffffff) * (ulonglong)uVar2 >> 0x20) +
                       (longlong)(int)uVar16 * (longlong)(int)uVar2 & 0xffffffff;
              bVar25 = true;
              bVar4 = true;
              if ((uVar13 & 0xffffffff) < uVar24) {
                bVar4 = false;
                if (*(uint *)(iVar1 + 0x2004) < (int)uVar10 * uVar2) goto LAB_00048fac;
              }
              else if (*(uint *)(iVar1 + 0x2004) < (int)uVar10 * uVar2) {
LAB_00048fac:
                bVar25 = false;
              }
              if (uVar24 == (uVar13 & 0xffffffff)) {
                if (bVar25) break;
              }
              else if (bVar4) break;
            }
          }
          else {
            lVar17 = -(ulonglong)(uVar16 == 0) - (uVar16 - 1);
            if ((uVar16 & 0xffffffff) == 0) goto LAB_00048f2c;
LAB_00048f4c:
            if ((uVar16 + lVar17 & 0xffffffff) == 0) goto LAB_00048f58;
          }
          bVar25 = uVar10 != 0;
          uVar10 = uVar10 - 1;
          uVar16 = (uVar16 - 1) + (ulonglong)bVar25;
          bVar25 = CARRY8(uVar13,uVar23);
          uVar13 = uVar13 + uVar23;
          uVar12 = uVar12 + bVar25;
        } while ((uVar12 & 0xffffffff) == 0);
      }
      lVar14 = lVar20 + uVar15 * 4 + uVar27 * -4 + 0x2004 + (uVar28 & 0x3fffffff) * 4;
      uVar12 = 0;
      lVar18 = 0;
      lVar17 = uVar6 - 0x2050;
      lVar30 = lVar14;
      lVar29 = uVar7 + 1;
      do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
        lVar17 = lVar17 + -4;
        uVar2 = *(uint *)lVar17;
        lVar30 = lVar30 + -4;
        uVar3 = *(uint *)lVar30;
        uVar21 = ((uVar10 & 0xffffffff) * (ulonglong)uVar2 >> 0x20) +
                 (longlong)(int)uVar16 * (longlong)(int)uVar2;
        iVar9 = (int)uVar10;
        uVar13 = uVar12 + (longlong)iVar9 * (longlong)(int)uVar2;
        lVar18 = (ulonglong)(uVar3 < uVar13) +
                 lVar18 + (ulonglong)CARRY8(uVar12,(longlong)iVar9 * (longlong)(int)uVar2);
        uVar24 = -lVar18;
        *(uint *)lVar30 = uVar3 - (int)uVar13;
        uVar12 = uVar21 + lVar18;
        lVar18 = -((ulonglong)(uVar21 < uVar24) + (longlong)((int)uVar24 >> 0x1f));
        lVar29 = lVar29 + -1;
      } while (lVar29 != 0);
      uVar2 = *(uint *)(iVar1 + 0x1ffc);
      *(uint *)(iVar1 + 0x1ffc) = uVar2 - (int)uVar12;
      iVar5 = (int)((uVar22 - uVar8 & 0xffffffff) << 2);
      *(int *)(q_p + iVar5 + -4) = iVar9;
      if ((longlong)-((ulonglong)(uVar2 < uVar12) + lVar18) < 0) {
                    /* Unresolved local var: u64 carry2@[???] */
        *(int *)(q_p + iVar5 + -4) = iVar9 + -1;
        uVar16 = 0;
        lVar17 = uVar6 - 0x2050;
        lVar30 = uVar7 + 1;
        do {
                    /* Unresolved local var: u64 t2@[???] */
          lVar14 = lVar14 + -4;
          uVar12 = (ulonglong)*(uint *)lVar14;
          lVar17 = lVar17 + -4;
          uVar10 = uVar16 + uVar12;
          uVar16 = (ulonglong)CARRY8(uVar16,uVar12) +
                   (ulonglong)CARRY8(uVar10,(ulonglong)*(uint *)lVar17);
          *(uint *)lVar14 = (int)uVar10 + *(uint *)lVar17;
          lVar30 = lVar30 + -1;
        } while (lVar30 != 0);
        *(int *)(iVar1 + 0x1ffc) = *(int *)(iVar1 + 0x1ffc) + (int)uVar16;
      }
                    /* Unresolved local var: u64 uu@[???]
                       Unresolved local var: u64 qhat@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: i64 carry@[???]
                       Unresolved local var: i64 t@[???] */
      uVar16 = uVar8 & 0xffffffff;
      uVar8 = uVar8 - 1;
      uVar28 = uVar28 + 1;
    } while (uVar16 != 0);
  }
  return;
}

