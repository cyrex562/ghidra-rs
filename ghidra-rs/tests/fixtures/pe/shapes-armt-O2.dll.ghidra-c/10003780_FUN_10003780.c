
void FUN_10003780(void)

{
  code *pcVar1;
  longlong lVar2;
  int iVar3;
  uint *puVar4;
  uint uVar5;
  int iVar6;
  int iVar7;
  uint *puVar8;
  int *piVar9;
  uint *puVar10;
  int *extraout_r2;
  uint uVar11;
  uint uVar12;
  int iVar13;
  uint uVar14;
  int iVar15;
  uint uVar16;
  int iVar17;
  int iVar18;
  uint uVar19;
  int iVar20;
  int iVar21;
  uint uVar22;
  uint uVar23;
  bool bVar24;
  ulonglong uVar25;
  undefined1 auVar26 [16];
  undefined8 uVar27;
  uint in_stack_00000000;
  undefined1 auStack_7ffffffe [2];
  uint auStack_7ffffffc [536869881];
  uint auStack_1018 [1021];
  
  uVar27 = FUN_10002cd0();
  piVar9 = (int *)((ulonglong)uVar27 >> 0x20);
  puVar4 = (uint *)uVar27;
  uVar5 = 1;
  if ((in_stack_00000000 != 0) &&
     (uVar5 = 1 << (0x20U - LZCOUNT(((in_stack_00000000 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) &
              0x1ffff, 7 < uVar5)) {
    uVar5 = 8;
  }
  uVar19 = (in_stack_00000000 & 0xffff) >> 3;
  if ((in_stack_00000000 & 7) != 0) {
    uVar19 = uVar19 + 1;
  }
  uVar19 = -uVar5 & (uVar19 + uVar5) - 1 & 0xffff;
  uVar5 = uVar19 >> 2;
  if (uVar19 != 0) {
    uVar12 = uVar19;
    puVar8 = puVar4;
    do {
      *puVar8 = 0;
      uVar12 = uVar12 - 4;
      puVar8 = puVar8 + 1;
    } while (uVar12 != 0);
  }
  uVar22 = uVar5 - 1;
  uVar12 = piVar9[uVar22];
  if (uVar12 == 0) {
    uVar11 = uVar5;
    do {
      uVar16 = uVar11;
      if (uVar16 - 1 == 0) {
        return;
      }
      uVar12 = piVar9[uVar16 - 2];
      uVar11 = uVar16 - 1;
    } while (uVar12 == 0);
    iVar15 = extraout_r2[uVar22];
    uVar11 = uVar16 - 2;
  }
  else {
    iVar15 = extraout_r2[uVar22];
    uVar11 = uVar22;
  }
  if (iVar15 == 0) {
    do {
      uVar22 = uVar5;
      iVar15 = extraout_r2[uVar22 - 2];
      uVar5 = uVar22 - 1;
    } while (iVar15 == 0);
    uVar22 = uVar22 - 2;
  }
  if (uVar11 < uVar22) {
    if (uVar19 != 0) {
      uVar5 = 0;
      do {
        *(undefined1 *)((int)puVar4 + uVar5) = *(undefined1 *)((int)piVar9 + uVar5);
        uVar5 = uVar5 + 1;
      } while (uVar5 < uVar19);
    }
    return;
  }
  iVar15 = LZCOUNT(iVar15);
  iVar6 = (0x20 - iVar15) * 0x4000000;
  uVar5 = iVar6 >> 0x1a;
  if (uVar22 != 0) {
    if ((int)uVar5 < 0) {
      uVar19 = uVar22;
      do {
        auStack_1018[uVar19 + 1] = extraout_r2[uVar19] << iVar15;
        uVar19 = uVar19 - 1;
      } while (uVar19 != 0);
    }
    else {
      uVar19 = extraout_r2[uVar22];
      uVar16 = uVar22;
      do {
        uVar14 = extraout_r2[uVar16 - 1];
        auStack_1018[uVar16 + 1] = uVar19 << iVar15 | uVar14 >> (uVar5 & 0xff);
        uVar16 = uVar16 - 1;
        uVar19 = uVar14;
      } while (uVar16 != 0);
    }
  }
  iVar18 = *extraout_r2;
  *(uint *)((int)register0x00000054 + uVar11 * 4 + 0xff0) =
       uVar12 >> (uVar5 & 0xff) & ~(iVar6 >> 0x1f);
  auStack_1018[1] = iVar18 << iVar15;
  if (uVar11 != 0) {
    if ((int)uVar5 < 0) {
      uVar19 = uVar11;
      do {
        *(int *)((int)register0x00000054 + uVar19 * 4 + 0xfec) = piVar9[uVar19] << iVar15;
        uVar19 = uVar19 - 1;
      } while (uVar19 != 0);
    }
    else {
      uVar19 = uVar11;
      do {
        uVar16 = piVar9[uVar19 - 1];
        *(uint *)((int)register0x00000054 + uVar19 * 4 + 0xfec) =
             uVar12 << iVar15 | uVar16 >> (uVar5 & 0xff);
        uVar19 = uVar19 - 1;
        uVar12 = uVar16;
      } while (uVar19 != 0);
    }
  }
  iVar7 = *piVar9;
  uVar19 = auStack_1018[uVar22 + 1];
  iVar6 = uVar22 * 4 + 0xfec;
  iVar21 = (int)register0x00000054 + uVar11 * 4 + uVar22 * -4 + 0xfec;
  iVar20 = uVar22 + 1;
  iVar18 = uVar11 - uVar22;
  do {
    iVar3 = iVar18 * 4 + iVar6;
    if (uVar19 == 0) {
                    /* WARNING: Does not return */
      pcVar1 = (code *)software_udf(0xf9,0x10003ac2);
      (*pcVar1)();
    }
    auVar26 = VectorCopyLong(CONCAT44(*(undefined4 *)((int)register0x00000054 + iVar3 + 4),
                                      *(undefined4 *)((int)register0x00000054 + iVar18 * 4 + iVar6))
                             ,4,1);
    auVar26 = VectorShiftLeft(auVar26,ZEXT816(0x20) << 0x40,8,1);
    uVar25 = auVar26._0_8_ | auVar26._8_8_;
    uVar16 = (uint)uVar25;
    uVar14 = (uint)(uVar25 >> 0x20);
    uVar25 = FUN_1000307c(uVar19,0,uVar16,uVar14);
    lVar2 = (uVar25 & 0xffffffff) * (ulonglong)uVar19;
    uVar12 = (uint)lVar2;
    uVar11 = uVar16 - uVar12;
    iVar13 = (uVar14 - ((int)(uVar25 >> 0x20) * uVar19 + (int)((ulonglong)lVar2 >> 0x20))) -
             (uint)(uVar16 < uVar12);
    if (uVar22 == 0) {
      do {
        iVar17 = (int)(uVar25 >> 0x20);
        if (iVar17 == 0) break;
        uVar25 = CONCAT44(iVar17 - (uint)((int)uVar25 == 0),(int)uVar25 + -1);
        bVar24 = CARRY4(uVar11,uVar19);
        uVar11 = uVar11 + uVar19;
        iVar17 = iVar13 + (uint)bVar24;
        iVar13 = 0;
      } while (iVar17 == 0);
    }
    else {
      do {
        iVar17 = (int)(uVar25 >> 0x20);
        if ((iVar17 == 0) &&
           (lVar2 = (uVar25 & 0xffffffff) * (ulonglong)auStack_1018[uVar22],
           uVar12 = (uint)((ulonglong)lVar2 >> 0x20),
           uVar12 < uVar11 ||
           uVar11 - uVar12 < (uint)((uint)lVar2 <= *(uint *)((int)register0x00000054 + iVar3 + -4)))
           ) break;
        uVar25 = CONCAT44(iVar17 - (uint)((int)uVar25 == 0),(int)uVar25 + -1);
        bVar24 = CARRY4(uVar11,uVar19);
        uVar11 = uVar11 + uVar19;
        iVar17 = iVar13 + (uint)bVar24;
        iVar13 = 0;
      } while (iVar17 == 0);
    }
    uVar12 = 0;
    iVar13 = 0;
    iVar17 = 0;
    do {
      uVar23 = *(uint *)(iVar21 + iVar17 * 4);
      lVar2 = (uVar25 & 0xffffffff) * (ulonglong)auStack_1018[iVar17 + 1];
      uVar16 = (uint)lVar2;
      uVar14 = (int)(uVar25 >> 0x20) * auStack_1018[iVar17 + 1] + (int)((ulonglong)lVar2 >> 0x20);
      uVar11 = uVar12 + uVar16;
      uVar16 = -(uint)(uVar23 < uVar11) - (iVar13 + (uint)CARRY4(uVar12,uVar16));
      *(uint *)(iVar21 + iVar17 * 4) = uVar23 - uVar11;
      uVar12 = uVar14 - uVar16;
      iVar13 = -(uint)(uVar14 < uVar16) - ((int)uVar16 >> 0x1f);
      iVar17 = iVar17 + 1;
    } while (iVar20 != iVar17);
    uVar11 = *(uint *)((int)register0x00000054 + iVar3 + 4);
    *(uint *)((int)register0x00000054 + iVar3 + 4) = uVar11 - uVar12;
    if (0x7fffffff < -(uint)(uVar11 < uVar12) - iVar13) {
      uVar12 = 0;
      iVar13 = 0;
      do {
        uVar16 = *(uint *)(iVar21 + iVar13 * 4);
        uVar14 = auStack_1018[iVar13 + 1];
        uVar11 = uVar12 + uVar16;
        *(uint *)(iVar21 + iVar13 * 4) = uVar11 + uVar14;
        uVar12 = (uint)CARRY4(uVar12,uVar16) + (uint)CARRY4(uVar11,uVar14);
        iVar13 = iVar13 + 1;
      } while (iVar20 != iVar13);
      *(uint *)((int)register0x00000054 + iVar3 + 4) =
           uVar12 + *(int *)((int)register0x00000054 + iVar3 + 4);
    }
    iVar21 = iVar21 + -4;
    bVar24 = iVar18 == 0;
    iVar18 = iVar18 + -1;
    if (bVar24) {
      if ((int)uVar5 < 0) {
        puVar8 = (uint *)((int)register0x00000054 + 0xfec);
        puVar10 = puVar4;
        do {
          iVar20 = iVar20 + -1;
          *puVar10 = *puVar8 >> iVar15;
          puVar8 = puVar8 + 1;
          puVar10 = puVar10 + 1;
        } while (iVar20 != 0);
      }
      else {
        puVar8 = (uint *)((int)register0x00000054 + 0xff0);
        puVar10 = puVar4;
        uVar19 = iVar7 << iVar15;
        do {
          uVar12 = *puVar8;
          iVar20 = iVar20 + -1;
          *puVar10 = uVar19 >> iVar15 | uVar12 << (uVar5 & 0xff);
          puVar8 = puVar8 + 1;
          puVar10 = puVar10 + 1;
          uVar19 = uVar12;
        } while (iVar20 != 0);
      }
      puVar4[uVar22] = *(uint *)((int)register0x00000054 + uVar22 * 4 + 0xfec) >> iVar15;
      return;
    }
  } while( true );
}

