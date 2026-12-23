
undefined1 __modei5(uchar *param_1,uchar *param_2,uchar *param_3,uchar *param_4,ulong64 param_5)

{
  ulonglong *puVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  ulonglong uVar6;
  longlong lVar7;
  byte bVar8;
  uint *puVar9;
  uint *puVar10;
  uint *extraout_x1;
  ulonglong uVar11;
  ulonglong uVar12;
  longlong lVar13;
  longlong lVar14;
  ulonglong uVar15;
  uint uVar16;
  longlong lVar17;
  longlong lVar18;
  ulonglong uVar19;
  uint uVar20;
  ulonglong uVar21;
  uint uVar22;
  ulonglong uVar23;
  uint uVar24;
  uint uVar25;
  uint *puVar26;
  longlong extraout_x15;
  undefined1 *puVar27;
  undefined1 auStack_7ffffffe [2];
  ulonglong auStack_7ffffffc [268435449];
  
  bVar8 = ___chkstk_ms();
  puVar9 = (uint *)(ulonglong)bVar8;
  lVar7 = extraout_x15 * -0x10;
  uVar20 = 1;
  if ((param_5 != 0) &&
     (uVar3 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_5 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar20 = uVar3 & 0x1ffff, (uVar3 & 0x1fff0) != 0)) {
    uVar20 = 0x10;
  }
  uVar3 = (uint)param_5 >> 3 & 0x1fff;
  if ((param_5 & 7) != 0) {
    uVar3 = uVar3 + 1;
  }
  uVar20 = (uVar3 + uVar20) - 1 & -uVar20;
  uVar19 = (ulonglong)(uVar20 >> 2) & 0x3fff;
  uVar23 = (ulonglong)uVar20 & 0xffff;
  uVar21 = uVar19 - 1;
  uVar3 = extraout_x1[uVar21];
  uVar24 = *(uint *)((longlong)param_3 + uVar21 * 4);
  if (((int)uVar3 < 0) && ((uVar20 & 0xffff) != 0)) {
    uVar25 = 1;
    puVar10 = extraout_x1;
    puVar26 = (uint *)param_4;
    uVar15 = uVar19;
    do {
      uVar22 = ~*puVar10 + uVar25;
      uVar25 = (uint)CARRY4(~*puVar10,uVar25);
      uVar15 = uVar15 - 1;
      *puVar26 = uVar22;
      puVar10 = puVar10 + 1;
      puVar26 = puVar26 + 1;
    } while (uVar15 != 0);
  }
  if ((int)uVar24 < 0) {
    puVar10 = (uint *)((longlong)param_4 + uVar23);
    if ((int)uVar23 == 0) {
      if (-1 < (int)uVar3) {
        param_4 = (uchar *)extraout_x1;
      }
      param_3 = (uchar *)puVar10;
      goto LAB_1400068a0;
    }
    uVar24 = 1;
    uVar15 = uVar23;
    uVar12 = uVar19;
    do {
      uVar25 = *(uint *)param_3;
      *(uint *)((longlong)param_4 + uVar15) = ~uVar25 + uVar24;
      uVar15 = uVar15 + 4;
      uVar24 = (uint)CARRY4(~uVar25,uVar24);
      uVar12 = uVar12 - 1;
      param_3 = (uchar *)((longlong)param_3 + 4);
    } while (uVar12 != 0);
    if (-1 < (int)uVar3) {
      param_4 = (uchar *)extraout_x1;
    }
  }
  else {
    if (-1 < (int)uVar3) {
      param_4 = (uchar *)extraout_x1;
    }
    puVar10 = (uint *)param_3;
    if ((int)uVar23 == 0) goto LAB_1400068a0;
  }
  uVar15 = uVar23;
  puVar26 = puVar9;
  do {
    uVar15 = uVar15 - 4;
    *puVar26 = 0;
    param_3 = (uchar *)puVar10;
    puVar26 = puVar26 + 1;
  } while (uVar15 != 0);
LAB_1400068a0:
  puVar27 = auStack_7ffffffe + uVar19 * 4 + lVar7 + 0x80001fda;
  puVar10 = (uint *)((longlong)param_4 + (uVar19 - 2) * 4);
  uVar15 = uVar19;
  while( true ) {
    uVar12 = uVar15 - 1;
    uVar24 = *(uint *)((longlong)param_4 + uVar12 * 4);
    if (uVar24 != 0) break;
    puVar27 = puVar27 + -4;
    puVar10 = puVar10 + -1;
    uVar15 = uVar12;
    if (uVar12 == 0) goto joined_r0x00014000690c;
  }
  uVar25 = *(uint *)((longlong)param_3 + uVar21 * 4);
  uVar11 = uVar19;
  if (uVar25 == 0) {
    uVar21 = uVar19;
    do {
      uVar11 = uVar21;
      uVar25 = *(uint *)((longlong)param_3 + (uVar11 - 2) * 4);
      uVar21 = uVar11 - 1;
    } while (uVar25 == 0);
    uVar21 = uVar11 - 2;
    uVar11 = uVar11 - 1;
  }
  if (uVar12 < uVar21) {
    if ((uVar20 & 0xffff) != 0) {
      uVar21 = 0;
      do {
        *(undefined1 *)((longlong)puVar9 + uVar21) = *(undefined1 *)((longlong)param_4 + uVar21);
        uVar21 = uVar21 + 1;
      } while (uVar21 < uVar23);
    }
  }
  else {
    uVar22 = (uint)LZCOUNT(uVar25);
    iVar5 = (0x20 - uVar22) * 0x4000000;
    uVar25 = iVar5 >> 0x1a;
    uVar20 = iVar5 >> 0x1f;
    if (uVar21 != 0) {
      uVar16 = *(uint *)((longlong)param_3 + uVar21 * 4);
      uVar23 = uVar21;
      do {
        uVar4 = uVar16 << (ulonglong)(uVar22 & 0x1f);
        uVar16 = *(uint *)((longlong)param_3 + (uVar23 - 1) * 4);
        uVar6 = uVar23 - 1;
        *(uint *)((longlong)auStack_7ffffffc + uVar23 * 4 + lVar7 + 0x7fffffd8) =
             uVar16 >> (ulonglong)(uVar25 & 0x1f) & (uVar20 ^ 0xffffffff) | uVar4;
        uVar23 = uVar6;
      } while (uVar6 != 0);
    }
    *(uint *)(auStack_7ffffffc + extraout_x15 * -2 + 0xffffffb) =
         *(uint *)param_3 << (ulonglong)(uVar22 & 0x1f);
    *(uint *)(auStack_7ffffffe + uVar12 * 4 + lVar7 + 0x1fdc + 0x80000002) =
         uVar24 >> (ulonglong)(uVar25 & 0x1f) & (uVar20 ^ 0xffffffff);
    if (uVar12 != 0) {
      lVar13 = -1;
      do {
        uVar16 = uVar24 << (ulonglong)(uVar22 & 0x1f);
        uVar24 = *puVar10;
        *(uint *)(puVar27 + lVar13 * 4) =
             uVar24 >> (ulonglong)(uVar25 & 0x1f) & (uVar20 ^ 0xffffffff) | uVar16;
        lVar13 = lVar13 + -1;
        puVar10 = puVar10 + -1;
      } while (uVar15 + lVar13 != 0);
    }
    lVar13 = lVar7 + -0x24;
    puVar27 = puVar27 + uVar11 * -4;
    puVar10 = (uint *)((longlong)auStack_7ffffffc + uVar21 * 4 + lVar13 + 0x7ffffffc);
    uVar23 = (ulonglong)*puVar10;
    *(uint *)(auStack_7ffffffe + lVar7 + 0x80001fda) =
         *(uint *)param_4 << (ulonglong)(uVar22 & 0x1f);
    lVar14 = uVar15 - uVar11;
    do {
      puVar1 = (ulonglong *)
               (auStack_7ffffffe + lVar14 * 4 + uVar21 * 4 + lVar7 + 0x1fdc + 0x7ffffffe);
      uVar15 = 0;
      if (uVar23 != 0) {
        uVar15 = *puVar1 / uVar23;
      }
      uVar12 = *puVar1 - uVar15 * uVar23;
      if (uVar21 == 0) {
        do {
          if (uVar15 >> 0x20 == 0) break;
          uVar12 = uVar12 + uVar23;
          uVar15 = uVar15 - 1;
        } while (uVar12 >> 0x20 == 0);
      }
      else {
        do {
          if ((uVar15 >> 0x20 == 0) &&
             (uVar15 * puVar10[-1] <= ((ulonglong)*(uint *)((longlong)puVar1 + -4) | uVar12 << 0x20)
             )) break;
          uVar12 = uVar12 + uVar23;
          uVar15 = uVar15 - 1;
        } while (uVar12 >> 0x20 == 0);
      }
      lVar18 = 0;
      lVar17 = 0;
      do {
        uVar12 = uVar15 * *(uint *)((longlong)auStack_7ffffffc + lVar17 * 4 + lVar13 + 0x7ffffffc);
        lVar18 = (ulonglong)*(uint *)(puVar27 + lVar17 * 4) - (lVar18 + (uVar12 & 0xffffffff));
        *(int *)(puVar27 + lVar17 * 4) = (int)lVar18;
        lVar17 = lVar17 + 1;
        lVar18 = (uVar12 >> 0x20) - (lVar18 >> 0x20);
      } while (uVar21 + 1 != lVar17);
      lVar18 = (ulonglong)*(uint *)((longlong)puVar1 + 4) - lVar18;
      *(int *)((longlong)puVar1 + 4) = (int)lVar18;
      if (lVar18 < 0) {
        uVar15 = 0;
        lVar17 = 0;
        do {
          uVar12 = uVar15 + *(uint *)(puVar27 + lVar17 * 4) +
                   (ulonglong)
                   *(uint *)((longlong)auStack_7ffffffc + lVar17 * 4 + lVar13 + 0x7ffffffc);
          *(int *)(puVar27 + lVar17 * 4) = (int)uVar12;
          lVar17 = lVar17 + 1;
          uVar15 = uVar12 >> 0x20;
        } while (uVar21 + 1 != lVar17);
        *(int *)((longlong)puVar1 + 4) = *(int *)((longlong)puVar1 + 4) + (int)(uVar12 >> 0x20);
      }
      puVar27 = puVar27 + -4;
      bVar2 = lVar14 != 0;
      lVar14 = lVar14 + -1;
    } while (bVar2);
    uVar24 = *(uint *)(auStack_7ffffffe + lVar7 + 0x80001fda);
    lVar13 = uVar21 + 1;
    puVar10 = (uint *)(auStack_7ffffffe + lVar7 + 0x80001fde);
    puVar26 = puVar9;
    do {
      uVar16 = uVar24 >> (ulonglong)(uVar22 & 0x1f);
      uVar24 = *puVar10;
      lVar13 = lVar13 + -1;
      *puVar26 = uVar24 << (ulonglong)(uVar25 & 0x1f) & (uVar20 ^ 0xffffffff) | uVar16;
      puVar10 = puVar10 + 1;
      puVar26 = puVar26 + 1;
    } while (lVar13 != 0);
    puVar9[uVar21] =
         *(uint *)(auStack_7ffffffe + uVar21 * 4 + lVar7 + 0x80001fda) >> (ulonglong)(uVar22 & 0x1f)
    ;
  }
joined_r0x00014000690c:
  if ((int)uVar3 < 0) {
    uVar20 = 1;
    puVar10 = puVar9;
    do {
      uVar3 = ~*puVar10 + uVar20;
      uVar20 = (uint)CARRY4(~*puVar10,uVar20);
      uVar19 = uVar19 - 1;
      puVar9 = puVar10 + 1;
      *puVar10 = uVar3;
      puVar10 = puVar9;
    } while (uVar19 != 0);
  }
  return (char)puVar9;
}

