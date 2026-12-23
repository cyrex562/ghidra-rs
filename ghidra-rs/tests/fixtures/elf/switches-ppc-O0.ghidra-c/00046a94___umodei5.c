
/* WARNING: Removing unreachable block (ram,0x00046e98) */
/* WARNING: Removing unreachable block (ram,0x00046e9c) */
/* WARNING: Removing unreachable block (ram,0x00046f34) */
/* WARNING: Removing unreachable block (ram,0x00046f38) */
/* WARNING: Restarted to delay deadcode elimination for space: stack */

void __umodei5(u8 *r_p,u8 *u_p,u8 *v_p,usize bits)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  bool bVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  int iVar13;
  longlong lVar12;
  longlong lVar14;
  ulonglong uVar15;
  uint *puVar16;
  longlong lVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  longlong lVar20;
  ulonglong in_r7;
  uint uVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  int iVar25;
  longlong lVar24;
  ulonglong uVar26;
  ulonglong uVar27;
  ulonglong uVar28;
  int iVar29;
  ulonglong uVar30;
  ulonglong uVar31;
  bool bVar32;
  byte bVar33;
  ulonglong uVar34;
  longlong lVar35;
  longlong lVar36;
  u64 uVar37;
  undefined1 uStack00000000;
  u64 in_stack_ffffbf98;
  
  uVar34 = ZEXT48(u_p);
  uVar27 = ZEXT48(r_p);
                    /* Unresolved local var: u16 byte_size@[???] */
  uVar9 = ZEXT48(&uStack00000000);
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if ((in_r7 & 0xffffffff) == 0) {
    uVar10 = 1;
  }
  else {
    uVar10 = (ulonglong)
             (uint)(1 << (0x20U - (int)LZCOUNT(((uint)((in_r7 + 7 & 0xffffffff) >> 3) & 0x3fff) - 1
                                               & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar10) {
      uVar10 = 8;
    }
  }
  uVar10 = (((in_r7 & 0xffffffff) >> 3 & 0x1fff) - (ulonglong)((in_r7 & 7) == 0)) + uVar10 & -uVar10
  ;
  uVar11 = uVar10 & 0xffff;
  uVar22 = (uVar10 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: u32[2048] vn@[???]
                       Unresolved local var: u32[2049] un@[???]
                       Unresolved local var: usize m@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
  if (uVar11 != 0) {
    lVar14 = uVar27 - 4;
    do {
      *(undefined4 *)(lVar14 + 4) = 0;
      uVar26 = lVar14 + 8;
      lVar14 = lVar14 + 4;
    } while ((uVar26 & 0xffffffff) != (uVar27 + uVar11 & 0xffffffff));
  }
  uVar21 = *(uint *)u_p;
  uVar30 = uVar22 - 1;
  uVar26 = uVar30;
  if (uVar21 == 0) {
    uVar23 = uVar34;
    do {
      uVar22 = uVar22 - 1;
      if (uVar22 == 0) {
        return;
      }
      uVar21 = *(uint *)((int)uVar23 + 4);
      uVar23 = uVar23 + 4;
      uVar26 = uVar26 - 1;
    } while (uVar21 == 0);
  }
  iVar25 = *(int *)v_p;
  iVar29 = 0;
  if (iVar25 == 0) {
    uVar22 = ZEXT48(v_p);
    do {
      uVar22 = uVar22 + 4;
      iVar25 = *(int *)uVar22;
      uVar30 = uVar30 - 1;
      iVar29 = iVar29 + 1;
    } while (iVar25 == 0);
  }
  if ((uVar26 & 0xffffffff) < (uVar30 & 0xffffffff)) {
    if (uVar11 < 2) {
      uVar11 = 1;
    }
    lVar14 = uVar34 - 1;
    lVar17 = uVar27 - 1;
    do {
      lVar14 = lVar14 + 1;
      lVar17 = lVar17 + 1;
      *(undefined1 *)lVar17 = *(undefined1 *)lVar14;
      uVar11 = uVar11 - 1;
    } while (uVar11 != 0);
  }
  else {
    uVar27 = 0x20 - LZCOUNT(iVar25);
    uVar4 = (uint)((uVar27 & 0xffffffff) << 0x1a) | (uint)((uVar27 & 0xffffffff) >> 6);
    bVar32 = (uVar30 & 0xffffffff) == 0;
    bVar33 = bVar32 << 1;
    uVar27 = uVar30 & 0x3fffffff;
    uVar3 = (int)uVar4 >> 0x1a;
    uVar10 = uVar10 & 0xfffc;
    iVar25 = (int)LZCOUNT(iVar25);
    if (!bVar32) {
      lVar17 = (uVar9 - 0x4050) + uVar27 * -4 + 0x1ff8;
      lVar14 = uVar10 + uVar27 * -4 + ZEXT48(v_p) + -8;
      if ((int)uVar3 < 0) {
        uVar11 = uVar30;
        do {
          lVar14 = lVar14 + 4;
          lVar17 = lVar17 + 4;
          *(int *)lVar17 = *(int *)lVar14 << iVar25;
          uVar11 = uVar11 - 1;
        } while (uVar11 != 0);
      }
      else {
        uVar11 = uVar30;
        do {
                    /* Unresolved local var: bool is_shl@[???] */
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg23(r23)] */
          lVar17 = lVar17 + 4;
          *(uint *)lVar17 =
               *(uint *)((int)lVar14 + 8) >> (uVar3 & 0x3f) | *(int *)(lVar14 + 4) << iVar25;
          uVar11 = uVar11 - 1;
          lVar14 = lVar14 + 4;
        } while (uVar11 != 0);
      }
    }
    uVar4 = (int)uVar4 >> 0x1f;
    uVar11 = uVar26 & 0x3fffffff;
    lVar17 = uVar9 - 0x2050;
                    /* Unresolved local var: bool is_shl@[???] */
    lVar14 = lVar17 + uVar11 * -4;
    *(uint *)((int)lVar14 + 0x1ffc) = uVar21 >> (uVar3 & 0x3f) & ~uVar4;
    if ((uVar26 & 0xffffffff) != 0) {
      lVar14 = lVar14 + 0x1ffc;
      lVar12 = uVar10 + uVar11 * -4 + uVar34 + -8;
      uVar34 = uVar26;
      do {
                    /* Unresolved local var: bool is_shl@[???] */
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg23(r23)] */
        lVar14 = lVar14 + 4;
        *(uint *)lVar14 =
             *(uint *)((int)lVar12 + 8) >> (uVar3 & 0x3f) & ~uVar4 | *(int *)(lVar12 + 4) << iVar25;
        uVar34 = uVar34 - 1;
        lVar12 = lVar12 + 4;
      } while (uVar34 != 0);
    }
    iVar5 = (int)(uVar9 - 0x4050) + (int)uVar27 * -4;
    uVar21 = *(uint *)(iVar5 + 0x1ffc);
    uVar22 = (ulonglong)uVar21;
    uVar26 = uVar26 - uVar30;
    uVar34 = 0;
    iVar6 = (int)((-uVar30 & 0xffffffff) << 2);
    lVar14 = uVar30 + 1;
    do {
      iVar7 = (int)lVar17 + ((int)uVar26 + (int)uVar30 & 0x3fffffffU) * -4;
      uVar31 = (ulonglong)*(uint *)(iVar7 + 0x2000);
      uVar1 = *(uint *)(iVar7 + 0x1ffc);
      uVar23 = (ulonglong)uVar1;
      uVar15 = uVar31;
      uVar37 = __udivdi3(in_stack_ffffbf98,CONCAT44(iVar6,(int)uVar10));
      iVar13 = (int)(uVar37 >> 0x20);
      uVar23 = CONCAT44((int)(uVar23 >> 0x20),iVar13);
      uVar15 = CONCAT44((int)(uVar15 >> 0x20),(int)uVar37);
      uVar18 = (longlong)(int)uVar37 * (longlong)(int)uVar21;
      uVar19 = uVar31 - uVar18;
      uVar18 = (ulonglong)uVar1 -
               (((uVar37 & 0xffffffff) * uVar22 >> 0x20) + (longlong)iVar13 * (longlong)(int)uVar21
               + (ulonglong)(uVar31 < uVar18));
      if ((bool)(bVar33 >> 1 & 1)) {
        do {
          bVar32 = true;
          if ((uVar15 & 0xffffffff) < 0x100000000) {
            if ((uVar23 & 0xffffffff) != 0) goto LAB_00046ef0;
LAB_00046ed8:
            if (bVar32) break;
          }
          else {
            bVar32 = false;
            if ((uVar23 & 0xffffffff) == 0) goto LAB_00046ed8;
LAB_00046ef0:
            if ((int)uVar23 == 0) break;
          }
          bVar32 = uVar15 != 0;
          uVar15 = uVar15 - 1;
          uVar23 = (uVar23 - 1) + (ulonglong)bVar32;
          bVar32 = CARRY8(uVar19,uVar22);
          uVar19 = uVar19 + uVar22;
          uVar18 = uVar18 + bVar32;
        } while ((uVar18 & 0xffffffff) == 0);
      }
      else {
        do {
          bVar32 = true;
          if ((uVar15 & 0xffffffff) < 0x100000000) {
            bVar32 = false;
            lVar12 = -(ulonglong)(uVar23 == 0) - (uVar23 - 1);
            if ((uVar23 & 0xffffffff) == 0) goto LAB_00046dd0;
LAB_00046df0:
            if ((uVar23 + lVar12 & 0xffffffff) == 0) {
LAB_00046dfc:
              uVar1 = *(uint *)(iVar5 + 0x2000);
              uVar31 = ((uVar15 & 0xffffffff) * (ulonglong)uVar1 >> 0x20) +
                       (longlong)(int)uVar23 * (longlong)(int)uVar1 & 0xffffffff;
              bVar32 = true;
              bVar8 = true;
              if ((uVar19 & 0xffffffff) < uVar31) {
                bVar8 = false;
                if (*(uint *)(iVar7 + 0x2004) < (int)uVar15 * uVar1) goto LAB_00046e50;
              }
              else if (*(uint *)(iVar7 + 0x2004) < (int)uVar15 * uVar1) {
LAB_00046e50:
                bVar32 = false;
              }
              if (uVar31 == (uVar19 & 0xffffffff)) {
                if (bVar32) break;
              }
              else if (bVar8) break;
            }
          }
          else {
            lVar12 = -(ulonglong)(uVar23 == 0) - (uVar23 - 1);
            if ((uVar23 & 0xffffffff) != 0) goto LAB_00046df0;
LAB_00046dd0:
            if (!bVar32) goto LAB_00046dfc;
          }
          bVar32 = uVar15 != 0;
          uVar15 = uVar15 - 1;
          uVar23 = (uVar23 - 1) + (ulonglong)bVar32;
          bVar32 = CARRY8(uVar19,uVar22);
          uVar19 = uVar19 + uVar22;
          uVar18 = uVar18 + bVar32;
        } while ((uVar18 & 0xffffffff) == 0);
      }
      lVar24 = 0;
      lVar20 = lVar17 + (ulonglong)((int)uVar27 * 4 + (int)uVar11 * -4 + 0x2004) +
                        (uVar34 & 0x3fffffff) * 4;
      uVar18 = 0;
      lVar12 = uVar9 - 0x2050;
      lVar36 = lVar20;
      lVar35 = lVar14;
      do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
        lVar12 = lVar12 + -4;
        uVar1 = *(uint *)lVar12;
        lVar36 = lVar36 + -4;
        uVar2 = *(uint *)lVar36;
        uVar28 = ((uVar15 & 0xffffffff) * (ulonglong)uVar1 >> 0x20) +
                 (longlong)(int)uVar23 * (longlong)(int)uVar1;
        uVar31 = (longlong)(int)uVar15 * (longlong)(int)uVar1;
        uVar19 = uVar18 + uVar31;
        lVar24 = (ulonglong)(uVar2 < uVar19) + lVar24 + (ulonglong)CARRY8(uVar18,uVar31);
        uVar31 = -lVar24;
        *(uint *)lVar36 = uVar2 - (int)uVar19;
        uVar18 = uVar28 + lVar24;
        lVar24 = -((ulonglong)(uVar28 < uVar31) + (longlong)((int)uVar31 >> 0x1f));
        lVar35 = lVar35 + -1;
      } while (lVar35 != 0);
      uVar1 = *(uint *)(iVar7 + 0x1ffc);
      *(uint *)(iVar7 + 0x1ffc) = uVar1 - (int)uVar18;
      if ((longlong)-((ulonglong)(uVar1 < uVar18) + lVar24) < 0) {
        uVar23 = 0;
                    /* Unresolved local var: u64 carry2@[???] */
        lVar12 = uVar9 - 0x2050;
        lVar36 = lVar14;
        do {
                    /* Unresolved local var: u64 t2@[???] */
          lVar20 = lVar20 + -4;
          uVar18 = (ulonglong)*(uint *)lVar20;
          lVar12 = lVar12 + -4;
          uVar15 = uVar23 + uVar18;
          uVar23 = (ulonglong)CARRY8(uVar23,uVar18) +
                   (ulonglong)CARRY8(uVar15,(ulonglong)*(uint *)lVar12);
          *(uint *)lVar20 = (int)uVar15 + *(uint *)lVar12;
          lVar36 = lVar36 + -1;
        } while (lVar36 != 0);
        *(int *)(iVar7 + 0x1ffc) = *(int *)(iVar7 + 0x1ffc) + (int)uVar23;
      }
                    /* Unresolved local var: u64 uu@[???]
                       Unresolved local var: u64 qhat@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: i64 carry@[???]
                       Unresolved local var: i64 t@[???] */
      uVar23 = uVar26 & 0xffffffff;
      uVar26 = uVar26 - 1;
      uVar34 = uVar34 + 1;
    } while (uVar23 != 0);
    puVar16 = (uint *)(r_p + (int)uVar10);
    lVar12 = uVar9 - 0x4c;
    do {
                    /* Unresolved local var: bool is_shl@[???] */
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg23(r23)] */
      puVar16 = puVar16 + -1;
      *puVar16 = *(int *)((int)lVar12 + -8) << (uVar3 & 0x3f) & ~uVar4 |
                 *(uint *)(lVar12 + -4) >> iVar25;
      lVar14 = lVar14 + -1;
      lVar12 = lVar12 + -4;
    } while (lVar14 != 0);
                    /* Unresolved local var: bool is_shl@[???] */
    *(uint *)(r_p + iVar29 * 4) = *(uint *)((int)lVar17 + iVar6 + 0x2000) >> iVar25;
  }
  return;
}

