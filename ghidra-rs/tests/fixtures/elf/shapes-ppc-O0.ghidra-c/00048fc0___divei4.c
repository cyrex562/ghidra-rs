
/* WARNING: Removing unreachable block (ram,0x000494d8) */
/* WARNING: Removing unreachable block (ram,0x000494dc) */
/* WARNING: Removing unreachable block (ram,0x00049574) */
/* WARNING: Removing unreachable block (ram,0x00049578) */
/* WARNING: Removing unreachable block (ram,0x000491e4) */
/* WARNING: Removing unreachable block (ram,0x000491f0) */
/* WARNING: Removing unreachable block (ram,0x000491f4) */
/* WARNING: Removing unreachable block (ram,0x00049208) */
/* WARNING: Restarted to delay deadcode elimination for space: stack */

void __divei4(u8 *q_p,u8 *u_p,u8 *v_p,usize bits)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  bool bVar4;
  int iVar5;
  int iVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  int iVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  longlong lVar13;
  ulonglong uVar14;
  int iVar15;
  ulonglong uVar16;
  longlong lVar17;
  longlong lVar18;
  uint uVar20;
  longlong lVar19;
  ulonglong uVar21;
  ulonglong uVar22;
  longlong lVar23;
  ulonglong uVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  bool bVar27;
  byte bVar28;
  ulonglong uVar29;
  ulonglong uVar30;
  longlong lVar31;
  longlong lVar32;
  u64 uVar33;
  undefined1 uStack00000000;
  u64 in_stack_ffffbf98;
  undefined4 in_stack_ffffbfa0;
  
  uVar29 = ZEXT48(v_p);
  uVar30 = ZEXT48(u_p);
                    /* Unresolved local var: u16 byte_size@[???] */
  uVar7 = ZEXT48(&uStack00000000);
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
  iVar15 = *(int *)v_p;
  uVar25 = (((ulonglong)(bits >> 3) & 0x1fff) - (ulonglong)((bits & 7) == 0)) + uVar8 & -uVar8;
  uVar8 = uVar25 & 0xffff;
  uVar24 = (uVar25 & 0xffffffff) >> 2 & 0x3fff;
  if ((*(int *)u_p < 0) && (uVar8 != 0)) {
                    /* Unresolved local var: u1 ov@[???] */
    uVar14 = 1;
    uVar16 = uVar24;
    if (uVar24 < 2) {
      uVar16 = 1;
    }
    lVar17 = uVar30 + (uVar25 & 0xfffc);
    do {
                    /* Unresolved local var: u32 new@[???] */
      lVar17 = lVar17 + -4;
      uVar21 = ~(ulonglong)*(uint *)lVar17;
      iVar3 = (int)uVar14;
      uVar14 = (ulonglong)CARRY8(uVar21,uVar14);
      *(uint *)lVar17 = (int)uVar21 + iVar3;
      uVar16 = uVar16 - 1;
    } while (uVar16 != 0);
  }
  lVar17 = ZEXT48(q_p) - 4;
  if ((iVar15 < 0) && (uVar8 != 0)) {
                    /* Unresolved local var: u1 ov@[???] */
    uVar14 = 1;
    uVar16 = uVar24;
    if (uVar24 < 2) {
      uVar16 = 1;
    }
    lVar18 = uVar29 + (uVar25 & 0xfffc);
    do {
                    /* Unresolved local var: u32 new@[???] */
      lVar18 = lVar18 + -4;
      uVar21 = ~(ulonglong)*(uint *)lVar18;
      iVar15 = (int)uVar14;
      uVar14 = (ulonglong)CARRY8(uVar21,uVar14);
      *(uint *)lVar18 = (int)uVar21 + iVar15;
      uVar16 = uVar16 - 1;
    } while (uVar16 != 0);
  }
  else {
                    /* Unresolved local var: u32[2048] vn@[???]
                       Unresolved local var: u32[2049] un@[???]
                       Unresolved local var: usize m@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
    if (uVar8 == 0) goto LAB_00049170;
  }
  lVar18 = lVar17;
  do {
    *(undefined4 *)(lVar18 + 4) = 0;
    uVar14 = lVar18 + 8;
    lVar18 = lVar18 + 4;
  } while ((uVar14 & 0xffffffff) != (ZEXT48(q_p) + uVar8 & 0xffffffff));
LAB_00049170:
  uVar20 = *(uint *)u_p;
  uVar14 = uVar24 - 1;
  uVar8 = uVar14;
  if (uVar20 == 0) {
    uVar16 = uVar30;
    uVar21 = uVar24;
    do {
      uVar21 = uVar21 - 1;
      if (uVar21 == 0) {
        return;
      }
      uVar20 = *(uint *)((int)uVar16 + 4);
      uVar16 = uVar16 + 4;
      uVar8 = uVar8 - 1;
    } while (uVar20 == 0);
  }
  iVar15 = *(int *)v_p;
  if (iVar15 == 0) {
    uVar16 = uVar29;
    do {
      uVar16 = uVar16 + 4;
      iVar15 = *(int *)uVar16;
      uVar14 = uVar14 - 1;
    } while (iVar15 == 0);
  }
  if ((uVar14 & 0xffffffff) <= (uVar8 & 0xffffffff)) {
    uVar16 = 0x20 - LZCOUNT(iVar15);
    uVar2 = (uint)((uVar16 & 0xffffffff) << 0x1a) | (uint)((uVar16 & 0xffffffff) >> 6);
    bVar27 = (uVar14 & 0xffffffff) == 0;
    bVar28 = bVar27 << 1;
    uVar16 = uVar14 & 0x3fffffff;
    uVar1 = (int)uVar2 >> 0x1a;
    iVar15 = (int)LZCOUNT(iVar15);
    uVar2 = (int)uVar2 >> 0x1f;
    if (!bVar27) {
      lVar18 = (uVar7 - 0x4050) + uVar16 * -4 + 0x1ff8;
      lVar23 = (uVar25 & 0xfffc) + uVar16 * -4 + uVar29 + -8;
      uVar29 = uVar14;
      do {
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg6(r6): 0;
                       DW_OP_stack_value] */
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg10(r10)] */
        lVar18 = lVar18 + 4;
        *(uint *)lVar18 =
             *(uint *)((int)lVar23 + 8) >> (uVar1 & 0x3f) & ~uVar2 | *(int *)(lVar23 + 4) << iVar15;
        uVar29 = uVar29 - 1;
        lVar23 = lVar23 + 4;
      } while (uVar29 != 0);
    }
    uVar29 = uVar8 & 0x3fffffff;
    lVar23 = uVar7 - 0x2050;
    lVar18 = lVar23 + uVar29 * -4;
    *(uint *)((int)lVar18 + 0x1ffc) = uVar20 >> (uVar1 & 0x3f) & ~uVar2;
    if ((uVar8 & 0xffffffff) != 0) {
      lVar18 = lVar18 + 0x1ffc;
      lVar32 = (uVar25 & 0xfffc) + uVar29 * -4 + uVar30 + -8;
      uVar30 = uVar8;
      do {
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg6(r6): 0;
                       DW_OP_stack_value] */
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg10(r10)] */
        lVar18 = lVar18 + 4;
        *(uint *)lVar18 =
             *(uint *)((int)lVar32 + 8) >> (uVar1 & 0x3f) & ~uVar2 | *(int *)(lVar32 + 4) << iVar15;
        uVar30 = uVar30 - 1;
        lVar32 = lVar32 + 4;
      } while (uVar30 != 0);
    }
    uVar8 = uVar8 - uVar14;
    iVar15 = (int)(uVar7 - 0x4050) - (int)(uVar16 * 4);
    uVar20 = *(uint *)(iVar15 + 0x1ffc);
    uVar25 = (ulonglong)uVar20;
    uVar30 = 0;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg6(r6): 0;
                       DW_OP_stack_value] */
    do {
      iVar3 = (int)lVar23 + ((int)uVar8 + (int)uVar14 & 0x3fffffffU) * -4;
      uVar26 = (ulonglong)*(uint *)(iVar3 + 0x2000);
      uVar1 = *(uint *)(iVar3 + 0x1ffc);
      uVar21 = (ulonglong)uVar1;
      uVar10 = uVar26;
      uVar33 = __udivdi3(in_stack_ffffbf98,CONCAT44(in_stack_ffffbfa0,q_p));
      iVar9 = (int)(uVar33 >> 0x20);
      uVar21 = CONCAT44((int)(uVar21 >> 0x20),iVar9);
      uVar10 = CONCAT44((int)(uVar10 >> 0x20),(int)uVar33);
      uVar11 = (longlong)(int)uVar33 * (longlong)(int)uVar20;
      uVar12 = uVar26 - uVar11;
      uVar11 = (ulonglong)uVar1 -
               (((uVar33 & 0xffffffff) * uVar25 >> 0x20) + (longlong)iVar9 * (longlong)(int)uVar20 +
               (ulonglong)(uVar26 < uVar11));
      if ((bool)(bVar28 >> 1 & 1)) {
        do {
          bVar27 = true;
          if ((uVar10 & 0xffffffff) < 0x100000000) {
            if ((uVar21 & 0xffffffff) != 0) goto LAB_00049530;
LAB_00049518:
            if (bVar27) break;
          }
          else {
            bVar27 = false;
            if ((uVar21 & 0xffffffff) == 0) goto LAB_00049518;
LAB_00049530:
            if ((int)uVar21 == 0) break;
          }
          bVar27 = uVar10 != 0;
          uVar10 = uVar10 - 1;
          uVar21 = (uVar21 - 1) + (ulonglong)bVar27;
          bVar27 = CARRY8(uVar12,uVar25);
          uVar12 = uVar12 + uVar25;
          uVar11 = uVar11 + bVar27;
        } while ((uVar11 & 0xffffffff) == 0);
      }
      else {
        do {
          bVar27 = true;
          if ((uVar10 & 0xffffffff) < 0x100000000) {
            bVar27 = false;
            lVar18 = -(ulonglong)(uVar21 == 0) - (uVar21 - 1);
            if ((uVar21 & 0xffffffff) == 0) goto LAB_00049410;
LAB_00049430:
            if ((uVar21 + lVar18 & 0xffffffff) == 0) {
LAB_0004943c:
              uVar1 = *(uint *)(iVar15 + 0x2000);
              uVar26 = ((uVar10 & 0xffffffff) * (ulonglong)uVar1 >> 0x20) +
                       (longlong)(int)uVar21 * (longlong)(int)uVar1 & 0xffffffff;
              bVar27 = true;
              bVar4 = true;
              if ((uVar12 & 0xffffffff) < uVar26) {
                bVar4 = false;
                if (*(uint *)(iVar3 + 0x2004) < (int)uVar10 * uVar1) goto LAB_00049490;
              }
              else if (*(uint *)(iVar3 + 0x2004) < (int)uVar10 * uVar1) {
LAB_00049490:
                bVar27 = false;
              }
              if (uVar26 == (uVar12 & 0xffffffff)) {
                if (bVar27) break;
              }
              else if (bVar4) break;
            }
          }
          else {
            lVar18 = -(ulonglong)(uVar21 == 0) - (uVar21 - 1);
            if ((uVar21 & 0xffffffff) != 0) goto LAB_00049430;
LAB_00049410:
            if (!bVar27) goto LAB_0004943c;
          }
          bVar27 = uVar10 != 0;
          uVar10 = uVar10 - 1;
          uVar21 = (uVar21 - 1) + (ulonglong)bVar27;
          bVar27 = CARRY8(uVar12,uVar25);
          uVar12 = uVar12 + uVar25;
          uVar11 = uVar11 + bVar27;
        } while ((uVar11 & 0xffffffff) == 0);
      }
      lVar13 = lVar23 + uVar16 * 4 + uVar29 * -4 + 0x2004 + (uVar30 & 0x3fffffff) * 4;
      uVar11 = 0;
      lVar19 = 0;
      lVar18 = uVar7 - 0x2050;
      lVar32 = lVar13;
      lVar31 = uVar14 + 1;
      do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
        lVar18 = lVar18 + -4;
        uVar1 = *(uint *)lVar18;
        lVar32 = lVar32 + -4;
        uVar2 = *(uint *)lVar32;
        uVar22 = ((uVar10 & 0xffffffff) * (ulonglong)uVar1 >> 0x20) +
                 (longlong)(int)uVar21 * (longlong)(int)uVar1;
        iVar9 = (int)uVar10;
        uVar12 = uVar11 + (longlong)iVar9 * (longlong)(int)uVar1;
        lVar19 = (ulonglong)(uVar2 < uVar12) +
                 lVar19 + (ulonglong)CARRY8(uVar11,(longlong)iVar9 * (longlong)(int)uVar1);
        uVar26 = -lVar19;
        *(uint *)lVar32 = uVar2 - (int)uVar12;
        uVar11 = uVar22 + lVar19;
        lVar19 = -((ulonglong)(uVar22 < uVar26) + (longlong)((int)uVar26 >> 0x1f));
        lVar31 = lVar31 + -1;
      } while (lVar31 != 0);
      uVar1 = *(uint *)(iVar3 + 0x1ffc);
      *(uint *)(iVar3 + 0x1ffc) = uVar1 - (int)uVar11;
      iVar6 = (int)((uVar24 - uVar8 & 0xffffffff) << 2);
      iVar5 = (int)lVar17;
      *(int *)(iVar5 + iVar6) = iVar9;
      if ((longlong)-((ulonglong)(uVar1 < uVar11) + lVar19) < 0) {
                    /* Unresolved local var: u64 carry2@[???] */
        *(int *)(iVar5 + iVar6) = iVar9 + -1;
        uVar21 = 0;
        lVar18 = uVar7 - 0x2050;
        lVar32 = uVar14 + 1;
        do {
                    /* Unresolved local var: u64 t2@[???] */
          lVar13 = lVar13 + -4;
          uVar11 = (ulonglong)*(uint *)lVar13;
          lVar18 = lVar18 + -4;
          uVar10 = uVar21 + uVar11;
          uVar21 = (ulonglong)CARRY8(uVar21,uVar11) +
                   (ulonglong)CARRY8(uVar10,(ulonglong)*(uint *)lVar18);
          *(uint *)lVar13 = (int)uVar10 + *(uint *)lVar18;
          lVar32 = lVar32 + -1;
        } while (lVar32 != 0);
        *(int *)(iVar3 + 0x1ffc) = *(int *)(iVar3 + 0x1ffc) + (int)uVar21;
      }
                    /* Unresolved local var: u64 uu@[???]
                       Unresolved local var: u64 qhat@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: i64 carry@[???]
                       Unresolved local var: i64 t@[???] */
      uVar21 = uVar8 & 0xffffffff;
      uVar8 = uVar8 - 1;
      uVar30 = uVar30 + 1;
    } while (uVar21 != 0);
  }
  return;
}

