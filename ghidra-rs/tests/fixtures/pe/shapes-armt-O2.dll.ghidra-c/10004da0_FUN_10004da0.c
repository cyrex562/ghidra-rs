
void FUN_10004da0(void)

{
  code *pcVar1;
  longlong lVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  uint *puVar8;
  int iVar9;
  uint *puVar10;
  uint *extraout_r2;
  uint extraout_r3;
  uint uVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  int iVar19;
  uint uVar20;
  uint *puVar21;
  uint uVar22;
  uint uVar23;
  int iVar24;
  bool bVar25;
  ulonglong uVar26;
  undefined1 auVar27 [16];
  undefined8 uVar28;
  uint auStack_7ffffffe [536869883];
  uint auStack_1012 [1019];
  
  uVar28 = FUN_10002cd0();
  puVar8 = (uint *)((ulonglong)uVar28 >> 0x20);
  puVar21 = (uint *)uVar28;
  uVar4 = 1;
  if ((extraout_r3 != 0) &&
     (uVar4 = 1 << (0x20U - LZCOUNT(((extraout_r3 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) &
              0x1ffff, 7 < uVar4)) {
    uVar4 = 8;
  }
  uVar17 = (extraout_r3 & 0xffff) >> 3;
  if ((extraout_r3 & 7) != 0) {
    uVar17 = uVar17 + 1;
  }
  uVar4 = -uVar4 & (uVar17 + uVar4) - 1;
  uVar18 = uVar4 & 0xffff;
  iVar24 = uVar4 * 0x10000;
  uVar4 = (uVar18 >> 2) - 1;
  uVar20 = uVar18 >> 2;
  uVar22 = extraout_r2[uVar4];
  uVar17 = puVar8[uVar4];
  if ((0x7fffffff < uVar17) && (iVar24 != 0)) {
    uVar11 = 1;
    uVar15 = uVar20;
    puVar10 = puVar8;
    do {
      uVar5 = *puVar10;
      *puVar10 = ~uVar5 + uVar11;
      uVar11 = (uint)CARRY4(~uVar5,uVar11);
      uVar15 = uVar15 - 1;
      puVar10 = puVar10 + 1;
    } while (uVar15 != 0);
  }
  if ((uVar22 < 0x80000000) || (iVar24 == 0)) {
    if (iVar24 != 0) goto LAB_10004e84;
  }
  else {
    uVar22 = 1;
    uVar11 = uVar20;
    puVar10 = extraout_r2;
    do {
      uVar15 = *puVar10;
      *puVar10 = ~uVar15 + uVar22;
      uVar22 = (uint)CARRY4(~uVar15,uVar22);
      uVar11 = uVar11 - 1;
      puVar10 = puVar10 + 1;
    } while (uVar11 != 0);
LAB_10004e84:
    uVar22 = uVar18;
    puVar10 = puVar21;
    do {
      *puVar10 = 0;
      uVar22 = uVar22 - 4;
      puVar10 = puVar10 + 1;
    } while (uVar22 != 0);
  }
  uVar22 = puVar8[uVar4];
  if (uVar22 == 0) {
    uVar11 = uVar20;
    do {
      uVar15 = uVar11;
      if (uVar15 - 1 == 0) goto LAB_10004eb8;
      uVar22 = puVar8[uVar15 - 2];
      uVar11 = uVar15 - 1;
    } while (uVar22 == 0);
    uVar15 = uVar15 - 2;
    uVar11 = extraout_r2[uVar4];
    if (uVar11 != 0) goto LAB_10004ea0;
LAB_10004f0c:
    uVar5 = uVar20;
    do {
      uVar4 = uVar5;
      uVar11 = extraout_r2[uVar4 - 2];
      uVar5 = uVar4 - 1;
    } while (uVar11 == 0);
    uVar4 = uVar4 - 2;
    if (uVar4 <= uVar15) {
LAB_10004f22:
      iVar24 = LZCOUNT(uVar11);
      iVar6 = (0x20 - iVar24) * 0x4000000;
      uVar18 = iVar6 >> 0x1a;
      if (uVar4 != 0) {
        uVar11 = uVar4;
        uVar5 = extraout_r2[uVar4];
        do {
          uVar7 = extraout_r2[uVar11 - 1];
          uVar5 = uVar5 << iVar24;
          if (uVar18 < 0x80000000) {
            uVar5 = uVar5 | uVar7 >> (uVar18 & 0xff);
          }
          auStack_1012[uVar11 + 1] = uVar5;
          uVar11 = uVar11 - 1;
          uVar5 = uVar7;
        } while (uVar11 != 0);
      }
      uVar11 = *extraout_r2;
      *(uint *)((int)register0x00000054 + uVar15 * 4 + 0xff6) =
           uVar22 >> (uVar18 & 0xff) & ~(iVar6 >> 0x1f);
      auStack_1012[1] = uVar11 << iVar24;
      if (uVar15 != 0) {
        uVar11 = uVar15;
        do {
          uVar5 = puVar8[uVar11 - 1];
          uVar22 = uVar22 << iVar24;
          if (uVar18 < 0x80000000) {
            uVar22 = uVar22 | uVar5 >> (uVar18 & 0xff);
          }
          *(uint *)((int)register0x00000054 + uVar11 * 4 + 0xff2) = uVar22;
          uVar11 = uVar11 - 1;
          uVar22 = uVar5;
        } while (uVar11 != 0);
      }
      uVar22 = *puVar8;
      uVar11 = auStack_1012[uVar4 + 1];
      iVar19 = (int)register0x00000054 + uVar15 * 4 + uVar4 * -4 + 0xff2;
      iVar6 = uVar4 * 4 + 0xff2;
      iVar13 = uVar4 + 1;
      iVar9 = uVar15 - uVar4;
      do {
        iVar3 = iVar9 * 4 + iVar6;
        if (uVar11 == 0) {
                    /* WARNING: Does not return */
          pcVar1 = (code *)software_udf(0xf9,0x1000516c);
          (*pcVar1)();
        }
        auVar27 = VectorCopyLong(CONCAT44(*(undefined4 *)((int)register0x00000054 + iVar3 + 4),
                                          *(undefined4 *)
                                           ((int)register0x00000054 + iVar9 * 4 + iVar6)),4,1);
        auVar27 = VectorShiftLeft(auVar27,ZEXT816(0x20) << 0x40,8,1);
        uVar26 = auVar27._0_8_ | auVar27._8_8_;
        uVar7 = (uint)uVar26;
        uVar16 = (uint)(uVar26 >> 0x20);
        uVar26 = FUN_1000307c(uVar11,0,uVar7,uVar16);
        lVar2 = (uVar26 & 0xffffffff) * (ulonglong)uVar11;
        uVar15 = (uint)lVar2;
        uVar5 = uVar7 - uVar15;
        iVar12 = (uVar16 - ((int)(uVar26 >> 0x20) * uVar11 + (int)((ulonglong)lVar2 >> 0x20))) -
                 (uint)(uVar7 < uVar15);
        if (uVar4 == 0) {
          do {
            iVar14 = (int)(uVar26 >> 0x20);
            if (iVar14 == 0) break;
            uVar26 = CONCAT44(iVar14 - (uint)((int)uVar26 == 0),(int)uVar26 + -1);
            bVar25 = CARRY4(uVar5,uVar11);
            uVar5 = uVar5 + uVar11;
            iVar14 = iVar12 + (uint)bVar25;
            iVar12 = 0;
          } while (iVar14 == 0);
        }
        else {
          do {
            iVar14 = (int)(uVar26 >> 0x20);
            if ((iVar14 == 0) &&
               (lVar2 = (uVar26 & 0xffffffff) * (ulonglong)auStack_1012[uVar4],
               uVar15 = (uint)((ulonglong)lVar2 >> 0x20),
               uVar15 < uVar5 ||
               uVar5 - uVar15 <
               (uint)((uint)lVar2 <= *(uint *)((int)register0x00000054 + iVar3 + -4)))) break;
            uVar26 = CONCAT44(iVar14 - (uint)((int)uVar26 == 0),(int)uVar26 + -1);
            bVar25 = CARRY4(uVar5,uVar11);
            uVar5 = uVar5 + uVar11;
            iVar14 = iVar12 + (uint)bVar25;
            iVar12 = 0;
          } while (iVar14 == 0);
        }
        uVar15 = 0;
        iVar12 = 0;
        iVar14 = 0;
        do {
          uVar23 = *(uint *)(iVar19 + iVar14 * 4);
          lVar2 = (uVar26 & 0xffffffff) * (ulonglong)auStack_1012[iVar14 + 1];
          uVar7 = (uint)lVar2;
          uVar16 = (int)(uVar26 >> 0x20) * auStack_1012[iVar14 + 1] +
                   (int)((ulonglong)lVar2 >> 0x20);
          uVar5 = uVar15 + uVar7;
          uVar7 = -(uint)(uVar23 < uVar5) - (iVar12 + (uint)CARRY4(uVar15,uVar7));
          *(uint *)(iVar19 + iVar14 * 4) = uVar23 - uVar5;
          uVar15 = uVar16 - uVar7;
          iVar12 = -(uint)(uVar16 < uVar7) - ((int)uVar7 >> 0x1f);
          iVar14 = iVar14 + 1;
        } while (iVar13 != iVar14);
        uVar5 = *(uint *)((int)register0x00000054 + iVar3 + 4);
        *(uint *)((int)register0x00000054 + iVar3 + 4) = uVar5 - uVar15;
        if (0x7fffffff < -(uint)(uVar5 < uVar15) - iVar12) {
          uVar15 = 0;
          iVar12 = 0;
          do {
            uVar7 = *(uint *)(iVar19 + iVar12 * 4);
            uVar16 = auStack_1012[iVar12 + 1];
            uVar5 = uVar15 + uVar7;
            *(uint *)(iVar19 + iVar12 * 4) = uVar5 + uVar16;
            uVar15 = (uint)CARRY4(uVar15,uVar7) + (uint)CARRY4(uVar5,uVar16);
            iVar12 = iVar12 + 1;
          } while (iVar13 != iVar12);
          *(uint *)((int)register0x00000054 + iVar3 + 4) =
               uVar15 + *(int *)((int)register0x00000054 + iVar3 + 4);
        }
        iVar19 = iVar19 + -4;
        bVar25 = iVar9 != 0;
        iVar9 = iVar9 + -1;
      } while (bVar25);
      puVar8 = (uint *)((int)register0x00000054 + 0xff6);
      puVar10 = puVar21;
      uVar22 = uVar22 << iVar24;
      do {
        uVar11 = *puVar8;
        uVar22 = uVar22 >> iVar24;
        if (uVar18 < 0x80000000) {
          uVar22 = uVar22 | uVar11 << (uVar18 & 0xff);
        }
        *puVar10 = uVar22;
        iVar13 = iVar13 + -1;
        puVar8 = puVar8 + 1;
        puVar10 = puVar10 + 1;
        uVar22 = uVar11;
      } while (iVar13 != 0);
      puVar21[uVar4] = *(uint *)((int)register0x00000054 + uVar4 * 4 + 0xff2) >> iVar24;
      goto LAB_10004eb8;
    }
  }
  else {
    uVar11 = extraout_r2[uVar4];
    uVar15 = uVar4;
    if (uVar11 == 0) goto LAB_10004f0c;
LAB_10004ea0:
    if (uVar4 <= uVar15) goto LAB_10004f22;
  }
  if (uVar18 != 0) {
    uVar4 = 0;
    do {
      *(undefined1 *)((int)puVar21 + uVar4) = *(undefined1 *)((int)puVar8 + uVar4);
      uVar4 = uVar4 + 1;
    } while (uVar4 < uVar18);
  }
LAB_10004eb8:
  if (0x7fffffff < uVar17) {
    uVar4 = 1;
    do {
      uVar17 = *puVar21;
      *puVar21 = uVar4 + ~uVar17;
      uVar4 = (uint)CARRY4(uVar4,~uVar17);
      uVar20 = uVar20 - 1;
      puVar21 = puVar21 + 1;
    } while (uVar20 != 0);
  }
  return;
}

