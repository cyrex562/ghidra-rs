
undefined1 __divei5(uchar *param_1,uchar *param_2,uchar *param_3,uchar *param_4,ulong64 param_5)

{
  uint uVar1;
  ulonglong *puVar2;
  bool bVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  ulonglong uVar8;
  longlong lVar9;
  byte bVar10;
  uint *puVar11;
  uint *puVar12;
  uint *extraout_x1;
  ulonglong uVar13;
  longlong lVar14;
  uint uVar15;
  longlong lVar16;
  ulonglong uVar17;
  longlong lVar18;
  longlong lVar19;
  uint uVar20;
  ulonglong uVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  ulonglong uVar24;
  uint uVar25;
  uint *puVar26;
  undefined1 *puVar27;
  longlong extraout_x15;
  undefined1 auStack_7ffffffe [2];
  ulonglong auStack_7ffffffc [268435449];
  
  bVar10 = ___chkstk_ms();
  puVar11 = (uint *)(ulonglong)bVar10;
  lVar9 = extraout_x15 * -0x10;
  uVar25 = 1;
  if ((param_5 != 0) &&
     (uVar5 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_5 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar25 = uVar5 & 0x1ffff, (uVar5 & 0x1fff0) != 0)) {
    uVar25 = 0x10;
  }
  uVar5 = (uint)param_5 >> 3 & 0x1fff;
  if ((param_5 & 7) != 0) {
    uVar5 = uVar5 + 1;
  }
  uVar25 = (uVar5 + uVar25) - 1 & -uVar25;
  uVar22 = (ulonglong)(uVar25 >> 2) & 0x3fff;
  uVar24 = (ulonglong)uVar25 & 0xffff;
  uVar23 = uVar22 - 1;
  uVar5 = extraout_x1[uVar23];
  uVar4 = *(uint *)((longlong)param_3 + uVar23 * 4);
  if (((int)uVar5 < 0) && ((uVar25 & 0xffff) != 0)) {
    uVar25 = 1;
    puVar12 = extraout_x1;
    puVar26 = (uint *)param_4;
    uVar13 = uVar22;
    do {
      uVar1 = ~*puVar12 + uVar25;
      uVar25 = (uint)CARRY4(~*puVar12,uVar25);
      uVar13 = uVar13 - 1;
      *puVar26 = uVar1;
      puVar12 = puVar12 + 1;
      puVar26 = puVar26 + 1;
    } while (uVar13 != 0);
  }
  if ((int)uVar4 < 0) {
    puVar12 = (uint *)((longlong)param_4 + uVar24);
    if ((int)uVar24 == 0) {
      if (-1 < (int)uVar5) {
        param_4 = (uchar *)extraout_x1;
      }
      param_3 = (uchar *)puVar12;
      goto LAB_140006cb0;
    }
    uVar25 = 1;
    uVar13 = uVar24;
    uVar17 = uVar22;
    do {
      uVar1 = *(uint *)param_3;
      *(uint *)((longlong)param_4 + uVar13) = ~uVar1 + uVar25;
      uVar13 = uVar13 + 4;
      uVar25 = (uint)CARRY4(~uVar1,uVar25);
      uVar17 = uVar17 - 1;
      param_3 = (uchar *)((longlong)param_3 + 4);
    } while (uVar17 != 0);
    if (-1 < (int)uVar5) {
      param_4 = (uchar *)extraout_x1;
    }
  }
  else {
    if (-1 < (int)uVar5) {
      param_4 = (uchar *)extraout_x1;
    }
    puVar12 = (uint *)param_3;
    if ((int)uVar24 == 0) goto LAB_140006cb0;
  }
  puVar26 = puVar11;
  do {
    uVar24 = uVar24 - 4;
    *puVar26 = 0;
    param_3 = (uchar *)puVar12;
    puVar26 = puVar26 + 1;
  } while (uVar24 != 0);
LAB_140006cb0:
  puVar27 = auStack_7ffffffe + uVar22 * 4 + lVar9 + 0x80001fda;
  puVar12 = (uint *)((longlong)param_4 + (uVar22 - 2) * 4);
  uVar24 = uVar22;
  while( true ) {
    uVar13 = uVar24 - 1;
    uVar25 = *(uint *)((longlong)param_4 + uVar13 * 4);
    if (uVar25 != 0) break;
    puVar27 = puVar27 + -4;
    puVar12 = puVar12 + -1;
    uVar24 = uVar13;
    if (uVar13 == 0) goto LAB_140006d24;
  }
  uVar1 = *(uint *)((longlong)param_3 + uVar23 * 4);
  uVar17 = uVar22;
  if (uVar1 == 0) {
    uVar23 = uVar22;
    do {
      uVar17 = uVar23;
      uVar1 = *(uint *)((longlong)param_3 + (uVar17 - 2) * 4);
      uVar23 = uVar17 - 1;
    } while (uVar1 == 0);
    uVar23 = uVar17 - 2;
    uVar17 = uVar17 - 1;
  }
  if (uVar23 <= uVar13) {
    uVar15 = (uint)LZCOUNT(uVar1);
    iVar7 = (0x20 - uVar15) * 0x4000000;
    uVar1 = iVar7 >> 0x1a;
    if (uVar23 != 0) {
      if ((int)uVar1 < 0) {
        uVar21 = uVar23;
        do {
          uVar8 = uVar21 - 1;
          *(uint *)((longlong)auStack_7ffffffc + uVar21 * 4 + lVar9 + 0x7fffffd8) =
               *(uint *)((longlong)param_3 + uVar21 * 4) << (ulonglong)(uVar15 & 0x1f);
          uVar21 = uVar8;
        } while (uVar8 != 0);
      }
      else {
        uVar20 = *(uint *)((longlong)param_3 + uVar23 * 4);
        uVar21 = uVar23;
        do {
          uVar6 = uVar20 << (ulonglong)(uVar15 & 0x1f);
          uVar20 = *(uint *)((longlong)param_3 + (uVar21 - 1) * 4);
          uVar8 = uVar21 - 1;
          *(uint *)((longlong)auStack_7ffffffc + uVar21 * 4 + lVar9 + 0x7fffffd8) =
               uVar20 >> (ulonglong)(uVar1 & 0x1f) | uVar6;
          uVar21 = uVar8;
        } while (uVar8 != 0);
      }
    }
    uVar20 = iVar7 >> 0x1f;
    *(uint *)(auStack_7ffffffc + extraout_x15 * -2 + 0xffffffb) =
         *(uint *)param_3 << (ulonglong)(uVar15 & 0x1f);
    *(uint *)(auStack_7ffffffe + uVar13 * 4 + lVar9 + 0x1fdc + 0x80000002) =
         uVar25 >> (ulonglong)(uVar1 & 0x1f) & (uVar20 ^ 0xffffffff);
    if (uVar13 != 0) {
      lVar14 = -1;
      do {
        uVar6 = uVar25 << (ulonglong)(uVar15 & 0x1f);
        uVar25 = *puVar12;
        *(uint *)(puVar27 + lVar14 * 4) =
             uVar25 >> (ulonglong)(uVar1 & 0x1f) & (uVar20 ^ 0xffffffff) | uVar6;
        lVar14 = lVar14 + -1;
        puVar12 = puVar12 + -1;
      } while (uVar24 + lVar14 != 0);
    }
    lVar14 = lVar9 + -0x24;
    puVar27 = puVar27 + uVar17 * -4;
    puVar12 = (uint *)((longlong)auStack_7ffffffc + uVar23 * 4 + lVar14 + 0x7ffffffc);
    uVar13 = (ulonglong)*puVar12;
    *(uint *)(auStack_7ffffffe + lVar9 + 0x80001fda) =
         *(uint *)param_4 << (ulonglong)(uVar15 & 0x1f);
    lVar16 = uVar24 - uVar17;
    do {
      puVar2 = (ulonglong *)
               (auStack_7ffffffe + lVar16 * 4 + uVar23 * 4 + lVar9 + 0x1fdc + 0x7ffffffe);
      uVar24 = 0;
      if (uVar13 != 0) {
        uVar24 = *puVar2 / uVar13;
      }
      uVar17 = *puVar2 - uVar24 * uVar13;
      if (uVar23 == 0) {
        do {
          if (uVar24 >> 0x20 == 0) break;
          uVar17 = uVar17 + uVar13;
          uVar24 = uVar24 - 1;
        } while (uVar17 >> 0x20 == 0);
      }
      else {
        do {
          if ((uVar24 >> 0x20 == 0) &&
             (uVar24 * puVar12[-1] <= ((ulonglong)*(uint *)((longlong)puVar2 + -4) | uVar17 << 0x20)
             )) break;
          uVar17 = uVar17 + uVar13;
          uVar24 = uVar24 - 1;
        } while (uVar17 >> 0x20 == 0);
      }
      lVar19 = 0;
      lVar18 = 0;
      do {
        uVar17 = uVar24 * *(uint *)((longlong)auStack_7ffffffc + lVar18 * 4 + lVar14 + 0x7ffffffc);
        lVar19 = (ulonglong)*(uint *)(puVar27 + lVar18 * 4) - (lVar19 + (uVar17 & 0xffffffff));
        *(int *)(puVar27 + lVar18 * 4) = (int)lVar19;
        lVar18 = lVar18 + 1;
        lVar19 = (uVar17 >> 0x20) - (lVar19 >> 0x20);
      } while (uVar23 + 1 != lVar18);
      uVar25 = *(uint *)((longlong)puVar2 + 4);
      puVar11[lVar16] = (uint)uVar24;
      lVar19 = (ulonglong)uVar25 - lVar19;
      *(int *)((longlong)puVar2 + 4) = (int)lVar19;
      if (lVar19 < 0) {
        uVar17 = 0;
        lVar18 = 0;
        puVar11[lVar16] = (uint)uVar24 - 1;
        do {
          uVar24 = uVar17 + *(uint *)(puVar27 + lVar18 * 4) +
                   (ulonglong)
                   *(uint *)((longlong)auStack_7ffffffc + lVar18 * 4 + lVar14 + 0x7ffffffc);
          *(int *)(puVar27 + lVar18 * 4) = (int)uVar24;
          lVar18 = lVar18 + 1;
          uVar17 = uVar24 >> 0x20;
        } while (uVar23 + 1 != lVar18);
        *(int *)((longlong)puVar2 + 4) = *(int *)((longlong)puVar2 + 4) + (int)(uVar24 >> 0x20);
      }
      puVar27 = puVar27 + -4;
      bVar3 = lVar16 != 0;
      lVar16 = lVar16 + -1;
    } while (bVar3);
  }
LAB_140006d24:
  if ((int)(uVar4 ^ uVar5) < 0) {
    uVar25 = 1;
    puVar12 = puVar11;
    do {
      uVar5 = ~*puVar12 + uVar25;
      uVar25 = (uint)CARRY4(~*puVar12,uVar25);
      uVar22 = uVar22 - 1;
      puVar11 = puVar12 + 1;
      *puVar12 = uVar5;
      puVar12 = puVar11;
    } while (uVar22 != 0);
  }
  return (char)puVar11;
}

