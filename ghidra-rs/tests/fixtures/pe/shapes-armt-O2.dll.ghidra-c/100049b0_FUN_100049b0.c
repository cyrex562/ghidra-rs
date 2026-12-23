
void FUN_100049b0(void)

{
  code *pcVar1;
  longlong lVar2;
  int iVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint *puVar9;
  uint *extraout_r2;
  uint *extraout_r3;
  uint uVar10;
  uint uVar11;
  int iVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  int iVar16;
  uint *puVar17;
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
  uint *local_1022;
  uint auStack_101a [1021];
  
  uVar27 = FUN_10002cd0();
  puVar17 = (uint *)((ulonglong)uVar27 >> 0x20);
  local_1022 = (uint *)uVar27;
  uVar13 = 1;
  if ((in_stack_00000000 != 0) &&
     (uVar13 = 1 << (0x20U - LZCOUNT(((in_stack_00000000 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff)
               & 0x1ffff, 7 < uVar13)) {
    uVar13 = 8;
  }
  uVar6 = (in_stack_00000000 & 0xffff) >> 3;
  if ((in_stack_00000000 & 7) != 0) {
    uVar6 = uVar6 + 1;
  }
  uVar22 = (uVar6 + uVar13) - 1 & -uVar13;
  uVar18 = uVar22 & 0xffff;
  iVar19 = uVar22 * 0x10000;
  uVar13 = (uVar18 >> 2) - 1;
  uVar7 = puVar17[uVar13];
  uVar6 = extraout_r2[uVar13];
  uVar4 = uVar18 >> 2;
  if ((0x7fffffff < uVar7) && (iVar19 != 0)) {
    uVar11 = 1;
    puVar23 = puVar17;
    puVar9 = extraout_r3;
    uVar14 = uVar4;
    do {
      uVar8 = *puVar23;
      *puVar9 = ~uVar8 + uVar11;
      uVar11 = (uint)CARRY4(~uVar8,uVar11);
      uVar14 = uVar14 - 1;
      puVar23 = puVar23 + 1;
      puVar9 = puVar9 + 1;
    } while (uVar14 != 0);
  }
  if ((int)uVar6 < 0) {
    puVar23 = (uint *)((int)extraout_r3 + (uVar22 & 0xffff));
    if (iVar19 == 0) {
      if ((int)uVar7 < 0) {
        puVar17 = extraout_r3;
      }
      goto LAB_10004aca;
    }
    uVar22 = 1;
    puVar9 = extraout_r2;
    uVar11 = uVar4;
    uVar14 = uVar18;
    do {
      uVar8 = *puVar9;
      *(uint *)((int)extraout_r3 + uVar14) = ~uVar8 + uVar22;
      uVar22 = (uint)CARRY4(~uVar8,uVar22);
      uVar14 = uVar14 + 4;
      uVar11 = uVar11 - 1;
      puVar9 = puVar9 + 1;
    } while (uVar11 != 0);
    if ((int)uVar7 < 0) {
      puVar17 = extraout_r3;
    }
  }
  else {
    if ((int)uVar7 < 0) {
      puVar17 = extraout_r3;
    }
    puVar23 = extraout_r2;
    if (iVar19 == 0) goto LAB_10004aca;
  }
  puVar9 = local_1022;
  do {
    *puVar9 = 0;
    uVar18 = uVar18 - 4;
    puVar9 = puVar9 + 1;
  } while (uVar18 != 0);
LAB_10004aca:
  iVar19 = (int)register0x00000054 + uVar4 * 4 + 0xfea;
  puVar9 = puVar17 + (uVar4 - 2);
  uVar18 = uVar4;
  while( true ) {
    uVar11 = uVar18 - 1;
    uVar22 = puVar17[uVar11];
    if (uVar22 != 0) break;
    puVar9 = puVar9 + -1;
    iVar19 = iVar19 + -4;
    uVar18 = uVar11;
    if (uVar11 == 0) goto LAB_10004b24;
  }
  uVar14 = puVar23[uVar13];
  uVar8 = uVar4;
  if (uVar14 == 0) {
    uVar13 = uVar4;
    do {
      uVar8 = uVar13;
      uVar14 = puVar23[uVar8 - 2];
      uVar13 = uVar8 - 1;
    } while (uVar14 == 0);
    uVar13 = uVar8 - 2;
    uVar8 = uVar8 - 1;
  }
  if (uVar13 <= uVar11) {
    iVar16 = LZCOUNT(uVar14);
    iVar5 = (0x20 - iVar16) * 0x4000000;
    uVar14 = iVar5 >> 0x1a;
    if (uVar13 != 0) {
      if ((int)uVar14 < 0) {
        uVar10 = uVar13;
        do {
          auStack_101a[uVar10 + 1] = puVar23[uVar10] << iVar16;
          uVar10 = uVar10 - 1;
        } while (uVar10 != 0);
      }
      else {
        uVar20 = puVar23[uVar13];
        uVar10 = uVar13;
        do {
          uVar21 = uVar20 << iVar16;
          uVar20 = puVar23[uVar10 - 1];
          auStack_101a[uVar10 + 1] = uVar20 >> (uVar14 & 0xff) | uVar21;
          uVar10 = uVar10 - 1;
        } while (uVar10 != 0);
      }
    }
    uVar10 = *puVar23;
    *(uint *)((int)register0x00000054 + uVar11 * 4 + 0xfee) =
         uVar22 >> (uVar14 & 0xff) & ~(iVar5 >> 0x1f);
    auStack_101a[1] = uVar10 << iVar16;
    if (uVar11 != 0) {
      iVar5 = -1;
      do {
        uVar11 = *puVar9;
        uVar22 = uVar22 << iVar16;
        if (uVar14 < 0x80000000) {
          uVar22 = uVar22 | uVar11 >> (uVar14 & 0xff);
        }
        *(uint *)(iVar19 + iVar5 * 4) = uVar22;
        iVar5 = iVar5 + -1;
        uVar22 = uVar11;
        puVar9 = puVar9 + -1;
      } while (uVar18 + iVar5 != 0);
    }
    iVar19 = iVar19 + uVar8 * -4;
    uVar22 = auStack_101a[uVar13 + 1];
    iVar5 = uVar13 * 4 + 0xfea;
    iVar16 = uVar18 - uVar8;
    do {
      iVar3 = iVar16 * 4 + iVar5;
      if (uVar22 == 0) {
                    /* WARNING: Does not return */
        pcVar1 = (code *)software_udf(0xf9,0x10004d80);
        (*pcVar1)();
      }
      auVar26 = VectorCopyLong(CONCAT44(*(undefined4 *)((int)register0x00000054 + iVar3 + 4),
                                        *(undefined4 *)
                                         ((int)register0x00000054 + iVar16 * 4 + iVar5)),4,1);
      auVar26 = VectorShiftLeft(auVar26,ZEXT816(0x20) << 0x40,8,1);
      uVar25 = auVar26._0_8_ | auVar26._8_8_;
      uVar8 = (uint)uVar25;
      uVar14 = (uint)(uVar25 >> 0x20);
      uVar25 = FUN_1000307c(uVar22,0,uVar8,uVar14);
      lVar2 = (uVar25 & 0xffffffff) * (ulonglong)uVar22;
      uVar18 = (uint)lVar2;
      uVar11 = uVar8 - uVar18;
      iVar12 = (uVar14 - ((int)(uVar25 >> 0x20) * uVar22 + (int)((ulonglong)lVar2 >> 0x20))) -
               (uint)(uVar8 < uVar18);
      if (uVar13 == 0) {
        do {
          iVar15 = (int)(uVar25 >> 0x20);
          if (iVar15 == 0) break;
          uVar25 = CONCAT44(iVar15 - (uint)((int)uVar25 == 0),(int)uVar25 + -1);
          bVar24 = CARRY4(uVar11,uVar22);
          uVar11 = uVar11 + uVar22;
          iVar15 = iVar12 + (uint)bVar24;
          iVar12 = 0;
        } while (iVar15 == 0);
      }
      else {
        do {
          iVar15 = (int)(uVar25 >> 0x20);
          if ((iVar15 == 0) &&
             (lVar2 = (uVar25 & 0xffffffff) * (ulonglong)auStack_101a[uVar13],
             uVar18 = (uint)((ulonglong)lVar2 >> 0x20),
             uVar18 < uVar11 ||
             uVar11 - uVar18 <
             (uint)((uint)lVar2 <= *(uint *)((int)register0x00000054 + iVar3 + -4)))) break;
          uVar25 = CONCAT44(iVar15 - (uint)((int)uVar25 == 0),(int)uVar25 + -1);
          bVar24 = CARRY4(uVar11,uVar22);
          uVar11 = uVar11 + uVar22;
          iVar15 = iVar12 + (uint)bVar24;
          iVar12 = 0;
        } while (iVar15 == 0);
      }
      uVar18 = 0;
      iVar12 = 0;
      iVar15 = 0;
      do {
        uVar14 = *(uint *)(iVar19 + iVar15 * 4);
        lVar2 = (uVar25 & 0xffffffff) * (ulonglong)auStack_101a[iVar15 + 1];
        uVar10 = (uint)lVar2;
        uVar11 = (int)(uVar25 >> 0x20) * auStack_101a[iVar15 + 1] + (int)((ulonglong)lVar2 >> 0x20);
        uVar8 = uVar18 + uVar10;
        *(uint *)(iVar19 + iVar15 * 4) = uVar14 - uVar8;
        uVar14 = -(uint)(uVar14 < uVar8) - (iVar12 + (uint)CARRY4(uVar18,uVar10));
        uVar18 = uVar11 - uVar14;
        iVar12 = -(uint)(uVar11 < uVar14) - ((int)uVar14 >> 0x1f);
        iVar15 = iVar15 + 1;
      } while (uVar13 + 1 != iVar15);
      uVar11 = *(uint *)((int)register0x00000054 + iVar3 + 4);
      local_1022[iVar16] = (uint)uVar25;
      *(uint *)((int)register0x00000054 + iVar3 + 4) = uVar11 - uVar18;
      if ((int)(-(uint)(uVar11 < uVar18) - iVar12) < 0) {
        iVar12 = 0;
        local_1022[iVar16] = (uint)uVar25 - 1;
        uVar18 = 0;
        do {
          uVar11 = *(uint *)(iVar19 + iVar12 * 4);
          uVar8 = auStack_101a[iVar12 + 1];
          uVar14 = uVar11 + uVar18;
          *(uint *)(iVar19 + iVar12 * 4) = uVar14 + uVar8;
          uVar18 = (uint)CARRY4(uVar11,uVar18) + (uint)CARRY4(uVar14,uVar8);
          iVar12 = iVar12 + 1;
        } while (uVar13 + 1 != iVar12);
        *(uint *)((int)register0x00000054 + iVar3 + 4) =
             *(int *)((int)register0x00000054 + iVar3 + 4) + uVar18;
      }
      iVar19 = iVar19 + -4;
      bVar24 = iVar16 != 0;
      iVar16 = iVar16 + -1;
    } while (bVar24);
  }
LAB_10004b24:
  if (0x7fffffff < (uVar7 ^ uVar6)) {
    uVar13 = 1;
    do {
      uVar6 = *local_1022;
      *local_1022 = uVar13 + ~uVar6;
      uVar13 = (uint)CARRY4(uVar13,~uVar6);
      uVar4 = uVar4 - 1;
      local_1022 = local_1022 + 1;
    } while (uVar4 != 0);
  }
  return;
}

