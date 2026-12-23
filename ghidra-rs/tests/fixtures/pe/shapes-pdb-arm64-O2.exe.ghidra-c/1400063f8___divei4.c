
undefined1 __divei4(uchar *param_1,uchar *param_2,uchar *param_3,ulong64 param_4)

{
  ulonglong *puVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  longlong lVar7;
  longlong lVar8;
  byte bVar9;
  uint *puVar10;
  uint *puVar11;
  uint *extraout_x1;
  longlong lVar12;
  ulonglong uVar13;
  longlong lVar14;
  longlong lVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  undefined1 *puVar22;
  longlong extraout_x15;
  ulonglong uVar23;
  uint uVar24;
  undefined1 auStack_7ffffffe [2];
  ulonglong auStack_7ffffffc [268435451];
  uint uStack_4;
  
  bVar9 = ___chkstk_ms();
  puVar10 = (uint *)(ulonglong)bVar9;
  lVar12 = extraout_x15 * -0x10;
  uVar21 = 1;
  if ((param_4 != 0) &&
     (uVar4 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_4 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar21 = uVar4 & 0x1ffff, (uVar4 & 0x1fff0) != 0)) {
    uVar21 = 0x10;
  }
  uVar4 = (uint)param_4 >> 3 & 0x1fff;
  if ((param_4 & 7) != 0) {
    uVar4 = uVar4 + 1;
  }
  uVar21 = (uVar4 + uVar21) - 1 & -uVar21;
  uVar16 = (ulonglong)(uVar21 >> 2) & 0x3fff;
  uVar18 = (ulonglong)uVar21 & 0xffff;
  uVar17 = uVar16 - 1;
  uVar4 = extraout_x1[uVar17];
  uVar3 = *(uint *)((longlong)param_3 + uVar17 * 4);
  if (((int)uVar4 < 0) && ((uVar21 & 0xffff) != 0)) {
    uVar21 = 1;
    puVar11 = extraout_x1;
    uVar23 = uVar16;
    do {
      uVar19 = ~*puVar11 + uVar21;
      uVar21 = (uint)CARRY4(~*puVar11,uVar21);
      uVar23 = uVar23 - 1;
      *puVar11 = uVar19;
      puVar11 = puVar11 + 1;
    } while (uVar23 != 0);
  }
  if (((int)uVar3 < 0) && ((int)uVar18 != 0)) {
    uVar21 = 1;
    puVar11 = (uint *)param_3;
    uVar23 = uVar16;
    do {
      uVar19 = ~*puVar11 + uVar21;
      uVar21 = (uint)CARRY4(~*puVar11,uVar21);
      uVar23 = uVar23 - 1;
      *puVar11 = uVar19;
      puVar11 = puVar11 + 1;
    } while (uVar23 != 0);
  }
  else if ((int)uVar18 == 0) goto LAB_1400064fc;
  puVar11 = puVar10;
  do {
    uVar18 = uVar18 - 4;
    *puVar11 = 0;
    puVar11 = puVar11 + 1;
  } while (uVar18 != 0);
LAB_1400064fc:
  uVar21 = extraout_x1[uVar17];
  uVar18 = uVar16 - 1;
  if (uVar21 == 0) {
    uVar18 = uVar16 - 1;
    puVar11 = extraout_x1 + (uVar16 - 2);
    do {
      if (uVar18 == 0) goto LAB_140006548;
      uVar21 = *puVar11;
      uVar18 = uVar18 - 1;
      puVar11 = puVar11 + -1;
    } while (uVar21 == 0);
  }
  uVar19 = *(uint *)((longlong)param_3 + uVar17 * 4);
  if (uVar19 == 0) {
    puVar11 = (uint *)((longlong)param_3 + (uVar16 - 2) * 4);
    do {
      uVar19 = *puVar11;
      uVar17 = uVar17 - 1;
      puVar11 = puVar11 + -1;
    } while (uVar19 == 0);
  }
  if (uVar17 <= uVar18) {
    uVar20 = (uint)LZCOUNT(uVar19);
    iVar6 = (0x20 - uVar20) * 0x4000000;
    uVar19 = iVar6 >> 0x1a;
    if (uVar17 != 0) {
      if ((int)uVar19 < 0) {
        uVar23 = uVar17;
        do {
          uVar13 = uVar23 - 1;
          *(uint *)((longlong)auStack_7ffffffc + uVar23 * 4 + lVar12 + 0x7fffffe8) =
               *(uint *)((longlong)param_3 + uVar23 * 4) << (ulonglong)(uVar20 & 0x1f);
          uVar23 = uVar13;
        } while (uVar13 != 0);
      }
      else {
        uVar24 = *(uint *)((longlong)param_3 + uVar17 * 4);
        uVar23 = uVar17;
        do {
          uVar5 = uVar24 << (ulonglong)(uVar20 & 0x1f);
          uVar24 = *(uint *)((longlong)param_3 + (uVar23 - 1) * 4);
          uVar13 = uVar23 - 1;
          *(uint *)((longlong)auStack_7ffffffc + uVar23 * 4 + lVar12 + 0x7fffffe8) =
               uVar24 >> (ulonglong)(uVar19 & 0x1f) | uVar5;
          uVar23 = uVar13;
        } while (uVar13 != 0);
      }
    }
    lVar7 = lVar12 + 0x1fec;
    uVar24 = iVar6 >> 0x1f;
    *(uint *)(auStack_7ffffffc + extraout_x15 * -2 + 0xffffffd) =
         *(uint *)param_3 << (ulonglong)(uVar20 & 0x1f);
    *(uint *)(auStack_7ffffffe + uVar18 * 4 + lVar7 + 0x80000002) =
         uVar21 >> (ulonglong)(uVar19 & 0x1f) & (uVar24 ^ 0xffffffff);
    if (uVar18 != 0) {
      uVar23 = uVar18;
      do {
        uVar5 = uVar21 << (ulonglong)(uVar20 & 0x1f);
        uVar21 = extraout_x1[uVar23 - 1];
        uVar13 = uVar23 - 1;
        *(uint *)(auStack_7ffffffe + uVar23 * 4 + lVar7 + 0x7ffffffe) =
             uVar21 >> (ulonglong)(uVar19 & 0x1f) & (uVar24 ^ 0xffffffff) | uVar5;
        uVar23 = uVar13;
      } while (uVar13 != 0);
    }
    lVar8 = lVar12 + -0x14;
    puVar11 = (uint *)((longlong)auStack_7ffffffc + uVar17 * 4 + lVar8 + 0x7ffffffc);
    uVar23 = (ulonglong)*puVar11;
    puVar22 = auStack_7ffffffe + uVar18 * 4 + uVar17 * -4 + lVar7 + 0x7ffffffe;
    *(uint *)(auStack_7ffffffe + lVar12 + 0x80001fea) = *extraout_x1 << (ulonglong)(uVar20 & 0x1f);
    lVar12 = uVar18 - uVar17;
    do {
      puVar1 = (ulonglong *)(auStack_7ffffffe + lVar12 * 4 + uVar17 * 4 + lVar7 + 0x7ffffffe);
      uVar18 = 0;
      if (uVar23 != 0) {
        uVar18 = *puVar1 / uVar23;
      }
      uVar13 = *puVar1 - uVar18 * uVar23;
      if (uVar17 == 0) {
        do {
          if (uVar18 >> 0x20 == 0) break;
          uVar13 = uVar13 + uVar23;
          uVar18 = uVar18 - 1;
        } while (uVar13 >> 0x20 == 0);
      }
      else {
        do {
          if ((uVar18 >> 0x20 == 0) &&
             (uVar18 * puVar11[-1] <= ((ulonglong)*(uint *)((longlong)puVar1 + -4) | uVar13 << 0x20)
             )) break;
          uVar13 = uVar13 + uVar23;
          uVar18 = uVar18 - 1;
        } while (uVar13 >> 0x20 == 0);
      }
      lVar15 = 0;
      lVar14 = 0;
      do {
        uVar13 = uVar18 * *(uint *)((longlong)auStack_7ffffffc + lVar14 * 4 + lVar8 + 0x7ffffffc);
        lVar15 = (ulonglong)*(uint *)(puVar22 + lVar14 * 4) - (lVar15 + (uVar13 & 0xffffffff));
        *(int *)(puVar22 + lVar14 * 4) = (int)lVar15;
        lVar14 = lVar14 + 1;
        lVar15 = (uVar13 >> 0x20) - (lVar15 >> 0x20);
      } while (uVar17 + 1 != lVar14);
      uVar21 = *(uint *)((longlong)puVar1 + 4);
      puVar10[lVar12] = (uint)uVar18;
      lVar15 = (ulonglong)uVar21 - lVar15;
      *(int *)((longlong)puVar1 + 4) = (int)lVar15;
      if (lVar15 < 0) {
        uVar13 = 0;
        lVar14 = 0;
        puVar10[lVar12] = (uint)uVar18 - 1;
        do {
          uVar18 = uVar13 + *(uint *)(puVar22 + lVar14 * 4) +
                   (ulonglong)
                   *(uint *)((longlong)auStack_7ffffffc + lVar14 * 4 + lVar8 + 0x7ffffffc);
          *(int *)(puVar22 + lVar14 * 4) = (int)uVar18;
          lVar14 = lVar14 + 1;
          uVar13 = uVar18 >> 0x20;
        } while (uVar17 + 1 != lVar14);
        *(int *)((longlong)puVar1 + 4) = *(int *)((longlong)puVar1 + 4) + (int)(uVar18 >> 0x20);
      }
      puVar22 = puVar22 + -4;
      bVar2 = lVar12 != 0;
      lVar12 = lVar12 + -1;
    } while (bVar2);
  }
LAB_140006548:
  if ((int)(uVar3 ^ uVar4) < 0) {
    uVar21 = 1;
    puVar11 = puVar10;
    do {
      uVar4 = ~*puVar11 + uVar21;
      uVar21 = (uint)CARRY4(~*puVar11,uVar21);
      uVar16 = uVar16 - 1;
      puVar10 = puVar11 + 1;
      *puVar11 = uVar4;
      puVar11 = puVar10;
    } while (uVar16 != 0);
  }
  return (char)puVar10;
}

