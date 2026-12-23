
void FUN_10004550(void)

{
  code *pcVar1;
  longlong lVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  uint *puVar6;
  uint *extraout_r2;
  uint *puVar7;
  uint *extraout_r3;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  int iVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint *puVar23;
  bool bVar24;
  ulonglong uVar25;
  undefined1 auVar26 [16];
  undefined8 uVar27;
  uint in_stack_00000000;
  uint auStack_7ffffffe [536869879];
  int local_1022;
  uint *local_101e;
  uint auStack_1012 [1019];
  
  uVar27 = FUN_10002cd0();
  puVar6 = (uint *)((ulonglong)uVar27 >> 0x20);
  local_101e = (uint *)uVar27;
  uVar10 = 1;
  if ((in_stack_00000000 != 0) &&
     (uVar10 = 1 << (0x20U - LZCOUNT(((in_stack_00000000 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff)
               & 0x1ffff, 7 < uVar10)) {
    uVar10 = 8;
  }
  uVar8 = (in_stack_00000000 & 0xffff) >> 3;
  if ((in_stack_00000000 & 7) != 0) {
    uVar8 = uVar8 + 1;
  }
  uVar18 = (uVar8 + uVar10) - 1 & -uVar10;
  uVar9 = uVar18 & 0xffff;
  uVar10 = (uVar9 >> 2) - 1;
  uVar20 = uVar9 >> 2;
  uVar11 = puVar6[uVar10];
  uVar8 = extraout_r2[uVar10];
  iVar4 = uVar18 * 0x10000;
  if ((0x7fffffff < uVar11) && (iVar4 != 0)) {
    uVar22 = 1;
    puVar23 = puVar6;
    puVar7 = extraout_r3;
    uVar12 = uVar20;
    do {
      uVar16 = *puVar23;
      *puVar7 = ~uVar16 + uVar22;
      uVar22 = (uint)CARRY4(~uVar16,uVar22);
      uVar12 = uVar12 - 1;
      puVar23 = puVar23 + 1;
      puVar7 = puVar7 + 1;
    } while (uVar12 != 0);
  }
  if ((int)uVar8 < 0) {
    puVar23 = (uint *)((int)extraout_r3 + (uVar18 & 0xffff));
    if (iVar4 == 0) {
      if ((int)uVar11 < 0) {
        puVar6 = extraout_r3;
      }
      goto LAB_10004680;
    }
    uVar8 = 1;
    puVar7 = extraout_r2;
    uVar18 = uVar9;
    uVar22 = uVar20;
    do {
      uVar12 = *puVar7;
      *(uint *)((int)extraout_r3 + uVar18) = uVar8 + ~uVar12;
      uVar8 = (uint)CARRY4(uVar8,~uVar12);
      uVar18 = uVar18 + 4;
      uVar22 = uVar22 - 1;
      puVar7 = puVar7 + 1;
    } while (uVar22 != 0);
    if ((int)uVar11 < 0) {
      puVar6 = extraout_r3;
    }
  }
  else {
    if ((int)uVar11 < 0) {
      puVar6 = extraout_r3;
    }
    puVar23 = extraout_r2;
    if (iVar4 == 0) goto LAB_10004680;
  }
  puVar7 = local_101e;
  uVar8 = uVar9;
  do {
    *puVar7 = 0;
    uVar8 = uVar8 - 4;
    puVar7 = puVar7 + 1;
  } while (uVar8 != 0);
LAB_10004680:
  local_1022 = (int)register0x00000054 + uVar20 * 4 + 0xff2;
  puVar7 = puVar6 + (uVar20 - 2);
  uVar8 = uVar20;
  while( true ) {
    uVar22 = uVar8 - 1;
    uVar18 = puVar6[uVar22];
    if (uVar18 != 0) break;
    puVar7 = puVar7 + -1;
    local_1022 = local_1022 + -4;
    uVar8 = uVar22;
    if (uVar22 == 0) goto LAB_100046c2;
  }
  uVar12 = puVar23[uVar10];
  uVar16 = uVar20;
  if (uVar12 == 0) {
    uVar10 = uVar20;
    do {
      uVar16 = uVar10;
      uVar12 = puVar23[uVar16 - 2];
      uVar10 = uVar16 - 1;
    } while (uVar12 == 0);
    uVar10 = uVar16 - 2;
    uVar16 = uVar16 - 1;
  }
  if (uVar22 < uVar10) {
    if (uVar9 != 0) {
      uVar10 = 0;
      do {
        *(undefined1 *)((int)local_101e + uVar10) = *(undefined1 *)((int)puVar6 + uVar10);
        uVar10 = uVar10 + 1;
      } while (uVar10 < uVar9);
    }
LAB_100046c2:
    if (uVar11 < 0x80000000) {
      return;
    }
  }
  else {
    iVar4 = LZCOUNT(uVar12);
    iVar5 = (0x20 - iVar4) * 0x4000000;
    uVar9 = iVar5 >> 0x1a;
    if (uVar10 != 0) {
      uVar12 = puVar23[uVar10];
      uVar21 = uVar10;
      do {
        uVar17 = puVar23[uVar21 - 1];
        uVar12 = uVar12 << iVar4;
        if (uVar9 < 0x80000000) {
          uVar12 = uVar12 | uVar17 >> (uVar9 & 0xff);
        }
        auStack_1012[uVar21 + 1] = uVar12;
        uVar21 = uVar21 - 1;
        uVar12 = uVar17;
      } while (uVar21 != 0);
    }
    uVar12 = *puVar23;
    *(uint *)((int)register0x00000054 + uVar22 * 4 + 0xff6) =
         uVar18 >> (uVar9 & 0xff) & ~(iVar5 >> 0x1f);
    auStack_1012[1] = uVar12 << iVar4;
    if (uVar22 != 0) {
      iVar5 = -1;
      do {
        uVar22 = *puVar7;
        uVar18 = uVar18 << iVar4;
        if (uVar9 < 0x80000000) {
          uVar18 = uVar18 | uVar22 >> (uVar9 & 0xff);
        }
        *(uint *)(local_1022 + iVar5 * 4) = uVar18;
        iVar5 = iVar5 + -1;
        puVar7 = puVar7 + -1;
        uVar18 = uVar22;
      } while (uVar8 + iVar5 != 0);
    }
    local_1022 = local_1022 + uVar16 * -4;
    uVar18 = *puVar6;
    uVar22 = auStack_1012[uVar10 + 1];
    iVar5 = uVar10 * 4 + 0xff2;
    iVar19 = uVar10 + 1;
    iVar13 = uVar8 - uVar16;
    do {
      iVar3 = iVar13 * 4 + iVar5;
      if (uVar22 == 0) {
                    /* WARNING: Does not return */
        pcVar1 = (code *)software_udf(0xf9,0x10004994);
        (*pcVar1)();
      }
      auVar26 = VectorCopyLong(CONCAT44(*(undefined4 *)((int)register0x00000054 + iVar3 + 4),
                                        *(undefined4 *)
                                         ((int)register0x00000054 + iVar13 * 4 + iVar5)),4,1);
      auVar26 = VectorShiftLeft(auVar26,ZEXT816(0x20) << 0x40,8,1);
      uVar25 = auVar26._0_8_ | auVar26._8_8_;
      uVar16 = (uint)uVar25;
      uVar8 = (uint)(uVar25 >> 0x20);
      uVar25 = FUN_1000307c(uVar22,0,uVar16,uVar8);
      lVar2 = (uVar25 & 0xffffffff) * (ulonglong)uVar22;
      uVar21 = (uint)lVar2;
      uVar12 = uVar16 - uVar21;
      iVar14 = (uVar8 - ((int)(uVar25 >> 0x20) * uVar22 + (int)((ulonglong)lVar2 >> 0x20))) -
               (uint)(uVar16 < uVar21);
      if (uVar10 == 0) {
        do {
          iVar15 = (int)(uVar25 >> 0x20);
          if (iVar15 == 0) break;
          uVar25 = CONCAT44(iVar15 - (uint)((int)uVar25 == 0),(int)uVar25 + -1);
          bVar24 = CARRY4(uVar12,uVar22);
          uVar12 = uVar12 + uVar22;
          iVar15 = iVar14 + (uint)bVar24;
          iVar14 = 0;
        } while (iVar15 == 0);
      }
      else {
        do {
          iVar15 = (int)(uVar25 >> 0x20);
          if ((iVar15 == 0) &&
             (lVar2 = (uVar25 & 0xffffffff) * (ulonglong)auStack_1012[uVar10],
             uVar8 = (uint)((ulonglong)lVar2 >> 0x20),
             uVar8 < uVar12 ||
             uVar12 - uVar8 < (uint)((uint)lVar2 <= *(uint *)((int)register0x00000054 + iVar3 + -4))
             )) break;
          uVar25 = CONCAT44(iVar15 - (uint)((int)uVar25 == 0),(int)uVar25 + -1);
          bVar24 = CARRY4(uVar12,uVar22);
          uVar12 = uVar12 + uVar22;
          iVar15 = iVar14 + (uint)bVar24;
          iVar14 = 0;
        } while (iVar15 == 0);
      }
      uVar8 = 0;
      iVar15 = 0;
      iVar14 = 0;
      do {
        uVar17 = *(uint *)(local_1022 + iVar14 * 4);
        lVar2 = (uVar25 & 0xffffffff) * (ulonglong)auStack_1012[iVar14 + 1];
        uVar21 = (uint)lVar2;
        uVar12 = (int)(uVar25 >> 0x20) * auStack_1012[iVar14 + 1] + (int)((ulonglong)lVar2 >> 0x20);
        uVar16 = uVar8 + uVar21;
        uVar21 = -(uint)(uVar17 < uVar16) - (iVar15 + (uint)CARRY4(uVar8,uVar21));
        *(uint *)(local_1022 + iVar14 * 4) = uVar17 - uVar16;
        uVar8 = uVar12 - uVar21;
        iVar15 = -(uint)(uVar12 < uVar21) - ((int)uVar21 >> 0x1f);
        iVar14 = iVar14 + 1;
      } while (iVar19 != iVar14);
      uVar12 = *(uint *)((int)register0x00000054 + iVar3 + 4);
      *(uint *)((int)register0x00000054 + iVar3 + 4) = uVar12 - uVar8;
      if (0x7fffffff < -(uint)(uVar12 < uVar8) - iVar15) {
        uVar8 = 0;
        iVar14 = 0;
        do {
          uVar16 = auStack_1012[iVar14 + 1];
          uVar21 = *(uint *)(local_1022 + iVar14 * 4);
          uVar12 = uVar8 + uVar21;
          *(uint *)(local_1022 + iVar14 * 4) = uVar12 + uVar16;
          uVar8 = (uint)CARRY4(uVar8,uVar21) + (uint)CARRY4(uVar12,uVar16);
          iVar14 = iVar14 + 1;
        } while (iVar19 != iVar14);
        *(uint *)((int)register0x00000054 + iVar3 + 4) =
             uVar8 + *(int *)((int)register0x00000054 + iVar3 + 4);
      }
      local_1022 = local_1022 + -4;
      bVar24 = iVar13 != 0;
      iVar13 = iVar13 + -1;
    } while (bVar24);
    puVar6 = (uint *)((int)register0x00000054 + 0xff6);
    puVar23 = local_101e;
    uVar8 = uVar18 << iVar4;
    do {
      uVar18 = *puVar6;
      uVar8 = uVar8 >> iVar4;
      if (uVar9 < 0x80000000) {
        uVar8 = uVar8 | uVar18 << (uVar9 & 0xff);
      }
      *puVar23 = uVar8;
      iVar19 = iVar19 + -1;
      puVar6 = puVar6 + 1;
      puVar23 = puVar23 + 1;
      uVar8 = uVar18;
    } while (iVar19 != 0);
    local_101e[uVar10] = *(uint *)((int)register0x00000054 + uVar10 * 4 + 0xff2) >> iVar4;
    if (-1 < (int)uVar11) {
      return;
    }
  }
  uVar10 = 1;
  do {
    uVar8 = *local_101e;
    *local_101e = uVar10 + ~uVar8;
    uVar10 = (uint)CARRY4(uVar10,~uVar8);
    uVar20 = uVar20 - 1;
    local_101e = local_101e + 1;
  } while (uVar20 != 0);
  return;
}

