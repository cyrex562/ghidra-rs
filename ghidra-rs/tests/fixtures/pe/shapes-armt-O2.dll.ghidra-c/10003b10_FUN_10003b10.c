
void FUN_10003b10(void)

{
  code *pcVar1;
  longlong lVar2;
  undefined4 *puVar3;
  int iVar4;
  int *extraout_r2;
  int iVar5;
  uint uVar6;
  int iVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  undefined4 *puVar14;
  uint uVar15;
  int iVar16;
  int iVar17;
  bool bVar18;
  ulonglong uVar19;
  undefined1 auVar20 [16];
  undefined8 uVar21;
  uint in_stack_00000000;
  undefined1 auStack_7ffffffe [2];
  uint auStack_7ffffffc [536869879];
  uint auStack_1020 [1023];
  
  uVar21 = FUN_10002cd0();
  iVar4 = (int)((ulonglong)uVar21 >> 0x20);
  puVar3 = (undefined4 *)uVar21;
  uVar11 = 1;
  if ((in_stack_00000000 != 0) &&
     (uVar11 = 1 << (0x20U - LZCOUNT(((in_stack_00000000 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff)
               & 0x1ffff, 7 < uVar11)) {
    uVar11 = 8;
  }
  uVar15 = (in_stack_00000000 & 0xffff) >> 3;
  if ((in_stack_00000000 & 7) != 0) {
    uVar15 = uVar15 + 1;
  }
  uVar15 = (uVar15 + uVar11) - 1 & -uVar11 & 0xffff;
  uVar11 = uVar15 >> 2;
  if (uVar15 != 0) {
    puVar14 = puVar3;
    do {
      *puVar14 = 0;
      uVar15 = uVar15 - 4;
      puVar14 = puVar14 + 1;
    } while (uVar15 != 0);
  }
  uVar9 = uVar11 - 1;
  uVar15 = *(uint *)(iVar4 + uVar9 * 4);
  if (uVar15 == 0) {
    uVar6 = uVar11;
    do {
      uVar13 = uVar6;
      if (uVar13 - 1 == 0) {
        return;
      }
      uVar15 = *(uint *)(iVar4 + -8 + uVar13 * 4);
      uVar6 = uVar13 - 1;
    } while (uVar15 == 0);
    iVar7 = extraout_r2[uVar9];
    uVar6 = uVar13 - 2;
  }
  else {
    iVar7 = extraout_r2[uVar9];
    uVar6 = uVar9;
  }
  if (iVar7 == 0) {
    do {
      uVar9 = uVar11;
      iVar7 = extraout_r2[uVar9 - 2];
      uVar11 = uVar9 - 1;
    } while (iVar7 == 0);
    uVar9 = uVar9 - 2;
    if (uVar6 < uVar9) {
      return;
    }
  }
  else if (uVar6 < uVar9) {
    return;
  }
  iVar7 = LZCOUNT(iVar7);
  iVar17 = (0x20 - iVar7) * 0x4000000;
  uVar11 = iVar17 >> 0x1a;
  if (uVar9 != 0) {
    if ((int)uVar11 < 0) {
      uVar13 = uVar9;
      do {
        auStack_1020[uVar13 + 1] = extraout_r2[uVar13] << iVar7;
        uVar13 = uVar13 - 1;
      } while (uVar13 != 0);
    }
    else {
      uVar13 = extraout_r2[uVar9];
      uVar10 = uVar9;
      do {
        uVar12 = extraout_r2[uVar10 - 1];
        auStack_1020[uVar10 + 1] = uVar13 << iVar7 | uVar12 >> (uVar11 & 0xff);
        uVar10 = uVar10 - 1;
        uVar13 = uVar12;
      } while (uVar10 != 0);
    }
  }
  iVar5 = *extraout_r2;
  *(uint *)((int)register0x00000054 + uVar6 * 4 + 0xfe8) =
       uVar15 >> (uVar11 & 0xff) & ~(iVar17 >> 0x1f);
  auStack_1020[1] = iVar5 << iVar7;
  if (uVar6 != 0) {
    if ((int)uVar11 < 0) {
      uVar11 = uVar6;
      do {
        *(int *)((int)register0x00000054 + uVar11 * 4 + 0xfe4) =
             *(int *)(iVar4 + uVar11 * 4) << iVar7;
        uVar11 = uVar11 - 1;
      } while (uVar11 != 0);
    }
    else {
      uVar13 = uVar6;
      do {
        uVar10 = *(uint *)(iVar4 + -4 + uVar13 * 4);
        *(uint *)((int)register0x00000054 + uVar13 * 4 + 0xfe4) =
             uVar15 << iVar7 | uVar10 >> (uVar11 & 0xff);
        uVar13 = uVar13 - 1;
        uVar15 = uVar10;
      } while (uVar13 != 0);
    }
  }
  uVar11 = auStack_1020[uVar9 + 1];
  iVar4 = uVar9 * 4 + 0xfe4;
  iVar17 = (int)register0x00000054 + uVar6 * 4 + uVar9 * -4 + 0xfe4;
  iVar7 = uVar6 - uVar9;
  do {
    iVar5 = iVar7 * 4 + iVar4;
    if (uVar11 == 0) {
                    /* WARNING: Does not return */
      pcVar1 = (code *)software_udf(0xf9,0x10003dfe);
      (*pcVar1)();
    }
    auVar20 = VectorCopyLong(CONCAT44(*(undefined4 *)((int)register0x00000054 + iVar5 + 4),
                                      *(undefined4 *)((int)register0x00000054 + iVar7 * 4 + iVar4)),
                             4,1);
    auVar20 = VectorShiftLeft(auVar20,ZEXT816(0x20) << 0x40,8,1);
    uVar19 = auVar20._0_8_ | auVar20._8_8_;
    uVar13 = (uint)uVar19;
    uVar10 = (uint)(uVar19 >> 0x20);
    uVar19 = FUN_1000307c(uVar11,0,uVar13,uVar10);
    lVar2 = (uVar19 & 0xffffffff) * (ulonglong)uVar11;
    uVar15 = (uint)lVar2;
    uVar6 = uVar13 - uVar15;
    iVar8 = (uVar10 - ((int)(uVar19 >> 0x20) * uVar11 + (int)((ulonglong)lVar2 >> 0x20))) -
            (uint)(uVar13 < uVar15);
    if (uVar9 == 0) {
      do {
        iVar16 = (int)(uVar19 >> 0x20);
        if (iVar16 == 0) break;
        uVar19 = CONCAT44(iVar16 - (uint)((int)uVar19 == 0),(int)uVar19 + -1);
        bVar18 = CARRY4(uVar6,uVar11);
        uVar6 = uVar6 + uVar11;
        iVar16 = iVar8 + (uint)bVar18;
        iVar8 = 0;
      } while (iVar16 == 0);
    }
    else {
      do {
        iVar16 = (int)(uVar19 >> 0x20);
        if ((iVar16 == 0) &&
           (lVar2 = (uVar19 & 0xffffffff) * (ulonglong)auStack_1020[uVar9],
           uVar15 = (uint)((ulonglong)lVar2 >> 0x20),
           uVar15 < uVar6 ||
           uVar6 - uVar15 < (uint)((uint)lVar2 <= *(uint *)((int)register0x00000054 + iVar5 + -4))))
        break;
        uVar19 = CONCAT44(iVar16 - (uint)((int)uVar19 == 0),(int)uVar19 + -1);
        bVar18 = CARRY4(uVar6,uVar11);
        uVar6 = uVar6 + uVar11;
        iVar16 = iVar8 + (uint)bVar18;
        iVar8 = 0;
      } while (iVar16 == 0);
    }
    uVar15 = 0;
    iVar8 = 0;
    iVar16 = 0;
    do {
      uVar12 = *(uint *)(iVar17 + iVar16 * 4);
      lVar2 = (uVar19 & 0xffffffff) * (ulonglong)auStack_1020[iVar16 + 1];
      uVar13 = (uint)lVar2;
      uVar10 = (int)(uVar19 >> 0x20) * auStack_1020[iVar16 + 1] + (int)((ulonglong)lVar2 >> 0x20);
      uVar6 = uVar15 + uVar13;
      uVar13 = -(uint)(uVar12 < uVar6) - (iVar8 + (uint)CARRY4(uVar15,uVar13));
      *(uint *)(iVar17 + iVar16 * 4) = uVar12 - uVar6;
      uVar15 = uVar10 - uVar13;
      iVar8 = -(uint)(uVar10 < uVar13) - ((int)uVar13 >> 0x1f);
      iVar16 = iVar16 + 1;
    } while (uVar9 + 1 != iVar16);
    uVar6 = *(uint *)((int)register0x00000054 + iVar5 + 4);
    *(uint *)((int)register0x00000054 + iVar5 + 4) = uVar6 - uVar15;
    puVar3[iVar7] = (int)uVar19;
    if ((int)(-(uint)(uVar6 < uVar15) - iVar8) < 0) {
      puVar3[iVar7] = (int)uVar19 + -1;
      uVar15 = 0;
      iVar8 = 0;
      do {
        uVar13 = *(uint *)(iVar17 + iVar8 * 4);
        uVar10 = auStack_1020[iVar8 + 1];
        uVar6 = uVar15 + uVar13;
        *(uint *)(iVar17 + iVar8 * 4) = uVar6 + uVar10;
        uVar15 = (uint)CARRY4(uVar15,uVar13) + (uint)CARRY4(uVar6,uVar10);
        iVar8 = iVar8 + 1;
      } while (uVar9 + 1 != iVar8);
      *(uint *)((int)register0x00000054 + iVar5 + 4) =
           uVar15 + *(int *)((int)register0x00000054 + iVar5 + 4);
    }
    iVar17 = iVar17 + -4;
    bVar18 = iVar7 == 0;
    iVar7 = iVar7 + -1;
    if (bVar18) {
      return;
    }
  } while( true );
}

