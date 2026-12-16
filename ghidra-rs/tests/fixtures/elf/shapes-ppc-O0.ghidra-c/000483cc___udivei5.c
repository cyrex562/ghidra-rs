
/* WARNING: Removing unreachable block (ram,0x00048810) */
/* WARNING: Removing unreachable block (ram,0x00048814) */
/* WARNING: Removing unreachable block (ram,0x000488ac) */
/* WARNING: Removing unreachable block (ram,0x000488b0) */

void __udivei5(u8 *q_p,u8 *u_p,u8 *v_p,usize bits)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  bool bVar4;
  int iVar5;
  ulonglong uVar6;
  int iVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  longlong lVar12;
  ulonglong uVar13;
  ulonglong in_r7;
  longlong lVar14;
  ulonglong uVar15;
  int iVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  uint uVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  longlong lVar22;
  ulonglong uVar23;
  longlong lVar24;
  bool bVar25;
  byte bVar26;
  ulonglong uVar27;
  ulonglong uVar28;
  longlong lVar29;
  longlong lVar30;
  u64 uVar31;
  undefined1 uStack00000000;
  u64 in_stack_ffffbfa8;
  u64 in_stack_ffffbfb0;
  
  uVar28 = ZEXT48(u_p);
                    /* Unresolved local var: u16 byte_size@[???] */
  uVar6 = ZEXT48(&uStack00000000);
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if ((in_r7 & 0xffffffff) == 0) {
    uVar13 = 1;
  }
  else {
    uVar13 = (ulonglong)
             (uint)(1 << (0x20U - (int)LZCOUNT(((uint)((in_r7 + 7 & 0xffffffff) >> 3) & 0x3fff) - 1
                                               & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar13) {
      uVar13 = 8;
    }
  }
  uVar13 = (((in_r7 & 0xffffffff) >> 3 & 0x1fff) - (ulonglong)((in_r7 & 7) == 0)) + uVar13 & -uVar13
  ;
  uVar21 = (uVar13 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: u32[2048] vn@[???]
                       Unresolved local var: u32[2049] un@[???]
                       Unresolved local var: usize m@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
  if ((uVar13 & 0xffff) != 0) {
    lVar22 = ZEXT48(q_p) - 4;
    do {
      *(undefined4 *)(lVar22 + 4) = 0;
      uVar17 = lVar22 + 8;
      lVar22 = lVar22 + 4;
    } while ((uVar17 & 0xffffffff) != (ZEXT48(q_p) + (uVar13 & 0xffff) & 0xffffffff));
  }
  uVar19 = *(uint *)u_p;
  uVar20 = uVar21 - 1;
  uVar17 = uVar20;
  if (uVar19 == 0) {
    uVar15 = uVar28;
    uVar27 = uVar21;
    do {
      uVar27 = uVar27 - 1;
      if (uVar27 == 0) {
        return;
      }
      uVar19 = *(uint *)((int)uVar15 + 4);
      uVar15 = uVar15 + 4;
      uVar17 = uVar17 - 1;
    } while (uVar19 == 0);
  }
  iVar16 = *(int *)v_p;
  if (iVar16 == 0) {
    uVar15 = ZEXT48(v_p);
    do {
      uVar15 = uVar15 + 4;
      iVar16 = *(int *)uVar15;
      uVar20 = uVar20 - 1;
    } while (iVar16 == 0);
  }
  if ((uVar20 & 0xffffffff) <= (uVar17 & 0xffffffff)) {
    uVar15 = 0x20 - LZCOUNT(iVar16);
    uVar2 = (uint)((uVar15 & 0xffffffff) << 0x1a) | (uint)((uVar15 & 0xffffffff) >> 6);
    uVar1 = (int)uVar2 >> 0x1a;
    bVar25 = (uVar20 & 0xffffffff) == 0;
    bVar26 = bVar25 << 1;
    uVar15 = uVar20 & 0x3fffffff;
    iVar16 = (int)LZCOUNT(iVar16);
    if (!bVar25) {
      lVar24 = (uVar6 - 0x404c) + uVar15 * -4 + 0x1ff8;
      lVar22 = (uVar13 & 0xfffc) + uVar15 * -4 + ZEXT48(v_p) + -8;
      if ((int)uVar1 < 0) {
        uVar27 = uVar20;
        do {
          lVar22 = lVar22 + 4;
          lVar24 = lVar24 + 4;
          *(int *)lVar24 = *(int *)lVar22 << iVar16;
          uVar27 = uVar27 - 1;
        } while (uVar27 != 0);
      }
      else {
        uVar27 = uVar20;
        do {
                    /* Unresolved local var: bool is_shl@[???] */
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg0(r0)] */
          lVar24 = lVar24 + 4;
          *(uint *)lVar24 =
               *(uint *)((int)lVar22 + 8) >> (uVar1 & 0x3f) | *(int *)(lVar22 + 4) << iVar16;
          uVar27 = uVar27 - 1;
          lVar22 = lVar22 + 4;
        } while (uVar27 != 0);
      }
    }
    uVar27 = uVar17 & 0x3fffffff;
    lVar24 = uVar6 - 0x204c;
    lVar22 = lVar24 + uVar27 * -4;
    *(uint *)((int)lVar22 + 0x1ffc) = uVar19 >> (uVar1 & 0x3f) & ~((int)uVar2 >> 0x1f);
    if ((uVar17 & 0xffffffff) != 0) {
      if ((int)uVar1 < 0) {
        lVar22 = lVar22 + 0x1ffc;
        lVar30 = (uVar13 & 0xfffc) + uVar27 * -4 + uVar28 + -8;
        uVar28 = uVar17;
        do {
          lVar30 = lVar30 + 4;
          lVar22 = lVar22 + 4;
          *(int *)lVar22 = *(int *)lVar30 << iVar16;
          uVar28 = uVar28 - 1;
        } while (uVar28 != 0);
      }
      else {
        lVar22 = lVar22 + 0x1ffc;
        lVar30 = (uVar13 & 0xfffc) + uVar27 * -4 + uVar28 + -8;
        uVar28 = uVar17;
        do {
                    /* Unresolved local var: bool is_shl@[???] */
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg0(r0)] */
          lVar22 = lVar22 + 4;
          *(uint *)lVar22 =
               *(uint *)((int)lVar30 + 8) >> (uVar1 & 0x3f) | *(int *)(lVar30 + 4) << iVar16;
          uVar28 = uVar28 - 1;
          lVar30 = lVar30 + 4;
        } while (uVar28 != 0);
      }
    }
    iVar16 = (int)(uVar6 - 0x404c) - (int)(uVar15 * 4);
    uVar19 = *(uint *)(iVar16 + 0x1ffc);
    uVar13 = (ulonglong)uVar19;
    uVar28 = 0;
    uVar17 = uVar17 - uVar20;
                    /* Unresolved local var: bool is_shl@[???] */
    do {
      iVar3 = (int)lVar24 + ((int)uVar17 + (int)uVar20 & 0x3fffffffU) * -4;
      uVar23 = (ulonglong)*(uint *)(iVar3 + 0x2000);
      uVar1 = *(uint *)(iVar3 + 0x1ffc);
      uVar8 = (ulonglong)uVar1;
      uVar9 = uVar23;
      uVar31 = __udivdi3(in_stack_ffffbfa8,in_stack_ffffbfb0);
      iVar7 = (int)(uVar31 >> 0x20);
      uVar8 = CONCAT44((int)(uVar8 >> 0x20),iVar7);
      uVar9 = CONCAT44((int)(uVar9 >> 0x20),(int)uVar31);
      uVar10 = (longlong)(int)uVar31 * (longlong)(int)uVar19;
      uVar11 = uVar23 - uVar10;
      uVar10 = (ulonglong)uVar1 -
               (((uVar31 & 0xffffffff) * uVar13 >> 0x20) + (longlong)iVar7 * (longlong)(int)uVar19 +
               (ulonglong)(uVar23 < uVar10));
      if ((bool)(bVar26 >> 1 & 1)) {
        do {
          bVar25 = true;
          if ((uVar9 & 0xffffffff) < 0x100000000) {
            if ((uVar8 & 0xffffffff) != 0) goto LAB_00048868;
LAB_00048850:
            if (bVar25) break;
          }
          else {
            bVar25 = false;
            if ((uVar8 & 0xffffffff) == 0) goto LAB_00048850;
LAB_00048868:
            if ((int)uVar8 == 0) break;
          }
          bVar25 = uVar9 != 0;
          uVar9 = uVar9 - 1;
          uVar8 = (uVar8 - 1) + (ulonglong)bVar25;
          bVar25 = CARRY8(uVar11,uVar13);
          uVar11 = uVar11 + uVar13;
          uVar10 = uVar10 + bVar25;
        } while ((uVar10 & 0xffffffff) == 0);
      }
      else {
        do {
          bVar25 = true;
          if ((uVar9 & 0xffffffff) < 0x100000000) {
            bVar25 = false;
            lVar22 = -(ulonglong)(uVar8 == 0) - (uVar8 - 1);
            if ((uVar8 & 0xffffffff) == 0) goto LAB_00048748;
LAB_00048768:
            if ((uVar8 + lVar22 & 0xffffffff) == 0) {
LAB_00048774:
              uVar1 = *(uint *)(iVar16 + 0x2000);
              uVar23 = ((uVar9 & 0xffffffff) * (ulonglong)uVar1 >> 0x20) +
                       (longlong)(int)uVar8 * (longlong)(int)uVar1 & 0xffffffff;
              bVar25 = true;
              bVar4 = true;
              if ((uVar11 & 0xffffffff) < uVar23) {
                bVar4 = false;
                if (*(uint *)(iVar3 + 0x2004) < (int)uVar9 * uVar1) goto LAB_000487c8;
              }
              else if (*(uint *)(iVar3 + 0x2004) < (int)uVar9 * uVar1) {
LAB_000487c8:
                bVar25 = false;
              }
              if (uVar23 == (uVar11 & 0xffffffff)) {
                if (bVar25) break;
              }
              else if (bVar4) break;
            }
          }
          else {
            lVar22 = -(ulonglong)(uVar8 == 0) - (uVar8 - 1);
            if ((uVar8 & 0xffffffff) != 0) goto LAB_00048768;
LAB_00048748:
            if (!bVar25) goto LAB_00048774;
          }
          bVar25 = uVar9 != 0;
          uVar9 = uVar9 - 1;
          uVar8 = (uVar8 - 1) + (ulonglong)bVar25;
          bVar25 = CARRY8(uVar11,uVar13);
          uVar11 = uVar11 + uVar13;
          uVar10 = uVar10 + bVar25;
        } while ((uVar10 & 0xffffffff) == 0);
      }
      lVar12 = lVar24 + uVar15 * 4 + uVar27 * -4 + 0x2004 + (uVar28 & 0x3fffffff) * 4;
      uVar10 = 0;
      lVar14 = 0;
      lVar22 = uVar6 - 0x204c;
      lVar30 = lVar12;
      lVar29 = uVar20 + 1;
      do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
        lVar22 = lVar22 + -4;
        uVar1 = *(uint *)lVar22;
        lVar30 = lVar30 + -4;
        uVar2 = *(uint *)lVar30;
        uVar18 = ((uVar9 & 0xffffffff) * (ulonglong)uVar1 >> 0x20) +
                 (longlong)(int)uVar8 * (longlong)(int)uVar1;
        iVar7 = (int)uVar9;
        uVar11 = uVar10 + (longlong)iVar7 * (longlong)(int)uVar1;
        lVar14 = (ulonglong)(uVar2 < uVar11) +
                 lVar14 + (ulonglong)CARRY8(uVar10,(longlong)iVar7 * (longlong)(int)uVar1);
        uVar23 = -lVar14;
        *(uint *)lVar30 = uVar2 - (int)uVar11;
        uVar10 = uVar18 + lVar14;
        lVar14 = -((ulonglong)(uVar18 < uVar23) + (longlong)((int)uVar23 >> 0x1f));
        lVar29 = lVar29 + -1;
      } while (lVar29 != 0);
      uVar1 = *(uint *)(iVar3 + 0x1ffc);
      *(uint *)(iVar3 + 0x1ffc) = uVar1 - (int)uVar10;
      iVar5 = (int)((uVar21 - uVar17 & 0xffffffff) << 2);
      *(int *)(q_p + iVar5 + -4) = iVar7;
      if ((longlong)-((ulonglong)(uVar1 < uVar10) + lVar14) < 0) {
                    /* Unresolved local var: u64 carry2@[???] */
        *(int *)(q_p + iVar5 + -4) = iVar7 + -1;
        uVar8 = 0;
        lVar22 = uVar6 - 0x204c;
        lVar30 = uVar20 + 1;
        do {
                    /* Unresolved local var: u64 t2@[???] */
          lVar12 = lVar12 + -4;
          uVar10 = (ulonglong)*(uint *)lVar12;
          lVar22 = lVar22 + -4;
          uVar9 = uVar8 + uVar10;
          uVar8 = (ulonglong)CARRY8(uVar8,uVar10) +
                  (ulonglong)CARRY8(uVar9,(ulonglong)*(uint *)lVar22);
          *(uint *)lVar12 = (int)uVar9 + *(uint *)lVar22;
          lVar30 = lVar30 + -1;
        } while (lVar30 != 0);
        *(int *)(iVar3 + 0x1ffc) = *(int *)(iVar3 + 0x1ffc) + (int)uVar8;
      }
                    /* Unresolved local var: u64 uu@[???]
                       Unresolved local var: u64 qhat@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: i64 carry@[???]
                       Unresolved local var: i64 t@[???] */
      uVar8 = uVar17 & 0xffffffff;
      uVar17 = uVar17 - 1;
      uVar28 = uVar28 + 1;
    } while (uVar8 != 0);
  }
  return;
}

