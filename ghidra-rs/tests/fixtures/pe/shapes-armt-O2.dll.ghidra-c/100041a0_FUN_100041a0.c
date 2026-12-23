
void FUN_100041a0(void)

{
  code *pcVar1;
  longlong lVar2;
  int iVar3;
  uint uVar4;
  uint *puVar5;
  uint *extraout_r2;
  uint extraout_r3;
  uint uVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  uint *puVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  int iVar16;
  uint *puVar17;
  int iVar18;
  uint uVar19;
  int iVar20;
  uint uVar21;
  bool bVar22;
  ulonglong uVar23;
  undefined1 auVar24 [16];
  undefined8 uVar25;
  uint auStack_7ffffffe [536869881];
  uint auStack_101a [1021];
  
  uVar25 = FUN_10002cd0();
  puVar5 = (uint *)((ulonglong)uVar25 >> 0x20);
  puVar17 = (uint *)uVar25;
  uVar4 = 1;
  if ((extraout_r3 != 0) &&
     (uVar4 = 1 << (0x20U - LZCOUNT(((extraout_r3 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) &
              0x1ffff, 7 < uVar4)) {
    uVar4 = 8;
  }
  uVar13 = (extraout_r3 & 0xffff) >> 3;
  if ((extraout_r3 & 7) != 0) {
    uVar13 = uVar13 + 1;
  }
  uVar13 = (uVar13 + uVar4) - 1 & -uVar4;
  uVar4 = uVar13 & 0xffff;
  iVar20 = uVar13 * 0x10000;
  uVar14 = (uVar4 >> 2) - 1;
  uVar19 = uVar4 >> 2;
  uVar21 = puVar5[uVar14];
  uVar13 = extraout_r2[uVar14];
  if ((0x7fffffff < uVar21) && (iVar20 != 0)) {
    uVar6 = 1;
    puVar10 = puVar5;
    uVar12 = uVar19;
    do {
      uVar9 = *puVar10;
      *puVar10 = uVar6 + ~uVar9;
      uVar6 = (uint)CARRY4(uVar6,~uVar9);
      uVar12 = uVar12 - 1;
      puVar10 = puVar10 + 1;
    } while (uVar12 != 0);
  }
  if ((uVar13 < 0x80000000) || (iVar20 == 0)) {
    if (iVar20 != 0) goto LAB_1000427a;
  }
  else {
    uVar6 = 1;
    uVar12 = uVar19;
    puVar10 = extraout_r2;
    do {
      uVar9 = *puVar10;
      *puVar10 = uVar6 + ~uVar9;
      uVar6 = (uint)CARRY4(uVar6,~uVar9);
      uVar12 = uVar12 - 1;
      puVar10 = puVar10 + 1;
    } while (uVar12 != 0);
LAB_1000427a:
    puVar10 = puVar17;
    do {
      *puVar10 = 0;
      uVar4 = uVar4 - 4;
      puVar10 = puVar10 + 1;
    } while (uVar4 != 0);
  }
  uVar4 = puVar5[uVar14];
  if (uVar4 == 0) {
    uVar6 = uVar19;
    do {
      uVar12 = uVar6;
      if (uVar12 - 1 == 0) goto LAB_100042d0;
      uVar4 = puVar5[uVar12 - 2];
      uVar6 = uVar12 - 1;
    } while (uVar4 == 0);
    uVar12 = uVar12 - 2;
    uVar6 = extraout_r2[uVar14];
    if (uVar6 != 0) goto LAB_10004298;
LAB_100042ba:
    uVar9 = uVar19;
    do {
      uVar14 = uVar9;
      uVar6 = extraout_r2[uVar14 - 2];
      uVar9 = uVar14 - 1;
    } while (uVar6 == 0);
    uVar14 = uVar14 - 2;
    if (uVar12 < uVar14) goto LAB_100042d0;
  }
  else {
    uVar6 = extraout_r2[uVar14];
    uVar12 = uVar14;
    if (uVar6 == 0) goto LAB_100042ba;
LAB_10004298:
    if (uVar12 < uVar14) goto LAB_100042d0;
  }
  iVar15 = LZCOUNT(uVar6);
  iVar20 = (0x20 - iVar15) * 0x4000000;
  uVar6 = iVar20 >> 0x1a;
  if (uVar14 != 0) {
    if ((int)uVar6 < 0) {
      uVar9 = uVar14;
      do {
        auStack_101a[uVar9 + 1] = extraout_r2[uVar9] << iVar15;
        uVar9 = uVar9 - 1;
      } while (uVar9 != 0);
    }
    else {
      uVar9 = uVar14;
      uVar7 = extraout_r2[uVar14];
      do {
        uVar11 = extraout_r2[uVar9 - 1];
        auStack_101a[uVar9 + 1] = uVar7 << iVar15 | uVar11 >> (uVar6 & 0xff);
        uVar9 = uVar9 - 1;
        uVar7 = uVar11;
      } while (uVar9 != 0);
    }
  }
  auStack_101a[1] = *extraout_r2 << iVar15;
  *(uint *)((int)register0x00000054 + uVar12 * 4 + 0xfee) =
       uVar4 >> (uVar6 & 0xff) & ~(iVar20 >> 0x1f);
  if (uVar12 != 0) {
    uVar9 = uVar12;
    do {
      uVar7 = puVar5[uVar9 - 1];
      uVar4 = uVar4 << iVar15;
      if (uVar6 < 0x80000000) {
        uVar4 = uVar4 | uVar7 >> (uVar6 & 0xff);
      }
      *(uint *)((int)register0x00000054 + uVar9 * 4 + 0xfea) = uVar4;
      uVar9 = uVar9 - 1;
      uVar4 = uVar7;
    } while (uVar9 != 0);
  }
  uVar4 = auStack_101a[uVar14 + 1];
  iVar18 = (int)register0x00000054 + uVar12 * 4 + uVar14 * -4 + 0xfea;
  iVar20 = uVar14 * 4 + 0xfea;
  iVar15 = uVar12 - uVar14;
  do {
    iVar3 = iVar15 * 4 + iVar20;
    if (uVar4 == 0) {
                    /* WARNING: Does not return */
      pcVar1 = (code *)software_udf(0xf9,0x10004532);
      (*pcVar1)();
    }
    auVar24 = VectorCopyLong(CONCAT44(*(undefined4 *)((int)register0x00000054 + iVar3 + 4),
                                      *(undefined4 *)((int)register0x00000054 + iVar15 * 4 + iVar20)
                                     ),4,1);
    auVar24 = VectorShiftLeft(auVar24,ZEXT816(0x20) << 0x40,8,1);
    uVar23 = auVar24._0_8_ | auVar24._8_8_;
    uVar9 = (uint)uVar23;
    uVar7 = (uint)(uVar23 >> 0x20);
    uVar23 = FUN_1000307c(uVar4,0,uVar9,uVar7);
    lVar2 = (uVar23 & 0xffffffff) * (ulonglong)uVar4;
    uVar6 = (uint)lVar2;
    uVar12 = uVar9 - uVar6;
    iVar8 = (uVar7 - ((int)(uVar23 >> 0x20) * uVar4 + (int)((ulonglong)lVar2 >> 0x20))) -
            (uint)(uVar9 < uVar6);
    if (uVar14 == 0) {
      do {
        iVar16 = (int)(uVar23 >> 0x20);
        if (iVar16 == 0) break;
        uVar23 = CONCAT44(iVar16 - (uint)((int)uVar23 == 0),(int)uVar23 + -1);
        bVar22 = CARRY4(uVar12,uVar4);
        uVar12 = uVar12 + uVar4;
        iVar16 = iVar8 + (uint)bVar22;
        iVar8 = 0;
      } while (iVar16 == 0);
    }
    else {
      do {
        iVar16 = (int)(uVar23 >> 0x20);
        if ((iVar16 == 0) &&
           (lVar2 = (uVar23 & 0xffffffff) * (ulonglong)auStack_101a[uVar14],
           uVar6 = (uint)((ulonglong)lVar2 >> 0x20),
           uVar6 < uVar12 ||
           uVar12 - uVar6 < (uint)((uint)lVar2 <= *(uint *)((int)register0x00000054 + iVar3 + -4))))
        break;
        uVar23 = CONCAT44(iVar16 - (uint)((int)uVar23 == 0),(int)uVar23 + -1);
        bVar22 = CARRY4(uVar12,uVar4);
        uVar12 = uVar12 + uVar4;
        iVar16 = iVar8 + (uint)bVar22;
        iVar8 = 0;
      } while (iVar16 == 0);
    }
    uVar6 = 0;
    iVar8 = 0;
    iVar16 = 0;
    do {
      uVar11 = *(uint *)(iVar18 + iVar16 * 4);
      lVar2 = (uVar23 & 0xffffffff) * (ulonglong)auStack_101a[iVar16 + 1];
      uVar9 = (uint)lVar2;
      uVar7 = (int)(uVar23 >> 0x20) * auStack_101a[iVar16 + 1] + (int)((ulonglong)lVar2 >> 0x20);
      uVar12 = uVar6 + uVar9;
      uVar9 = -(uint)(uVar11 < uVar12) - (iVar8 + (uint)CARRY4(uVar6,uVar9));
      *(uint *)(iVar18 + iVar16 * 4) = uVar11 - uVar12;
      uVar6 = uVar7 - uVar9;
      iVar8 = -(uint)(uVar7 < uVar9) - ((int)uVar9 >> 0x1f);
      iVar16 = iVar16 + 1;
    } while (uVar14 + 1 != iVar16);
    uVar12 = *(uint *)((int)register0x00000054 + iVar3 + 4);
    puVar17[iVar15] = (uint)uVar23;
    *(uint *)((int)register0x00000054 + iVar3 + 4) = uVar12 - uVar6;
    if ((int)(-(uint)(uVar12 < uVar6) - iVar8) < 0) {
      puVar17[iVar15] = (uint)uVar23 - 1;
      uVar6 = 0;
      iVar8 = 0;
      do {
        uVar9 = *(uint *)(iVar18 + iVar8 * 4);
        uVar7 = auStack_101a[iVar8 + 1];
        uVar12 = uVar6 + uVar9;
        *(uint *)(iVar18 + iVar8 * 4) = uVar12 + uVar7;
        uVar6 = (uint)CARRY4(uVar6,uVar9) + (uint)CARRY4(uVar12,uVar7);
        iVar8 = iVar8 + 1;
      } while (uVar14 + 1 != iVar8);
      *(uint *)((int)register0x00000054 + iVar3 + 4) =
           uVar6 + *(int *)((int)register0x00000054 + iVar3 + 4);
    }
    bVar22 = iVar15 != 0;
    iVar18 = iVar18 + -4;
    iVar15 = iVar15 + -1;
  } while (bVar22);
LAB_100042d0:
  if (0x7fffffff < (uVar13 ^ uVar21)) {
    uVar4 = 1;
    do {
      uVar13 = *puVar17;
      *puVar17 = uVar4 + ~uVar13;
      uVar4 = (uint)CARRY4(uVar4,~uVar13);
      uVar19 = uVar19 - 1;
      puVar17 = puVar17 + 1;
    } while (uVar19 != 0);
  }
  return;
}

