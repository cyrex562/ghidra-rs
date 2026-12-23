
void FUN_180006978(undefined8 param_1,undefined8 param_2,uint *param_3,uint *param_4,
                  ulonglong param_5)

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
  uint *puVar10;
  ulonglong uVar11;
  longlong lVar12;
  uint *puVar13;
  uint uVar14;
  longlong lVar15;
  ulonglong uVar16;
  longlong lVar17;
  longlong lVar18;
  uint uVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  uint *puVar24;
  uint uVar25;
  undefined1 *puVar26;
  longlong extraout_x15;
  uint *puVar27;
  undefined1 auVar28 [16];
  undefined1 auStack_7ffffffe [2];
  ulonglong auStack_7ffffffc [268435449];
  
  auVar28 = FUN_1800047e4();
  puVar24 = auVar28._8_8_;
  puVar10 = auVar28._0_8_;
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
  uVar21 = (ulonglong)(uVar25 >> 2) & 0x3fff;
  uVar23 = (ulonglong)uVar25 & 0xffff;
  uVar22 = uVar21 - 1;
  uVar5 = puVar24[uVar22];
  uVar4 = param_3[uVar22];
  if (((int)uVar5 < 0) && ((uVar25 & 0xffff) != 0)) {
    uVar25 = 1;
    puVar13 = puVar24;
    puVar27 = param_4;
    uVar11 = uVar21;
    do {
      uVar1 = ~*puVar13 + uVar25;
      uVar25 = (uint)CARRY4(~*puVar13,uVar25);
      uVar11 = uVar11 - 1;
      *puVar27 = uVar1;
      puVar13 = puVar13 + 1;
      puVar27 = puVar27 + 1;
    } while (uVar11 != 0);
  }
  if ((int)uVar4 < 0) {
    puVar13 = (uint *)((longlong)param_4 + uVar23);
    if ((int)uVar23 == 0) {
      if (-1 < (int)uVar5) {
        param_4 = puVar24;
      }
      param_3 = puVar13;
      goto LAB_180006aa0;
    }
    uVar25 = 1;
    uVar11 = uVar23;
    uVar16 = uVar21;
    do {
      uVar1 = *param_3;
      *(uint *)((longlong)param_4 + uVar11) = ~uVar1 + uVar25;
      uVar11 = uVar11 + 4;
      uVar25 = (uint)CARRY4(~uVar1,uVar25);
      uVar16 = uVar16 - 1;
      param_3 = param_3 + 1;
    } while (uVar16 != 0);
    if (-1 < (int)uVar5) {
      param_4 = puVar24;
    }
  }
  else {
    if (-1 < (int)uVar5) {
      param_4 = puVar24;
    }
    puVar13 = param_3;
    if ((int)uVar23 == 0) goto LAB_180006aa0;
  }
  puVar24 = puVar10;
  do {
    uVar23 = uVar23 - 4;
    *puVar24 = 0;
    param_3 = puVar13;
    puVar24 = puVar24 + 1;
  } while (uVar23 != 0);
LAB_180006aa0:
  puVar26 = auStack_7ffffffe + uVar21 * 4 + lVar9 + 0x80001fda;
  puVar24 = param_4 + (uVar21 - 2);
  uVar23 = uVar21;
  while( true ) {
    uVar11 = uVar23 - 1;
    uVar25 = param_4[uVar11];
    if (uVar25 != 0) break;
    puVar26 = puVar26 + -4;
    puVar24 = puVar24 + -1;
    uVar23 = uVar11;
    if (uVar11 == 0) goto LAB_180006b14;
  }
  uVar1 = param_3[uVar22];
  uVar16 = uVar21;
  if (uVar1 == 0) {
    uVar22 = uVar21;
    do {
      uVar16 = uVar22;
      uVar1 = param_3[uVar16 - 2];
      uVar22 = uVar16 - 1;
    } while (uVar1 == 0);
    uVar22 = uVar16 - 2;
    uVar16 = uVar16 - 1;
  }
  if (uVar22 <= uVar11) {
    uVar14 = (uint)LZCOUNT(uVar1);
    iVar7 = (0x20 - uVar14) * 0x4000000;
    uVar1 = iVar7 >> 0x1a;
    if (uVar22 != 0) {
      if ((int)uVar1 < 0) {
        uVar20 = uVar22;
        do {
          uVar8 = uVar20 - 1;
          *(uint *)((longlong)auStack_7ffffffc + uVar20 * 4 + lVar9 + 0x7fffffd8) =
               param_3[uVar20] << (ulonglong)(uVar14 & 0x1f);
          uVar20 = uVar8;
        } while (uVar8 != 0);
      }
      else {
        uVar19 = param_3[uVar22];
        uVar20 = uVar22;
        do {
          uVar6 = uVar19 << (ulonglong)(uVar14 & 0x1f);
          uVar19 = param_3[uVar20 - 1];
          uVar8 = uVar20 - 1;
          *(uint *)((longlong)auStack_7ffffffc + uVar20 * 4 + lVar9 + 0x7fffffd8) =
               uVar19 >> (ulonglong)(uVar1 & 0x1f) | uVar6;
          uVar20 = uVar8;
        } while (uVar8 != 0);
      }
    }
    uVar19 = iVar7 >> 0x1f;
    *(uint *)(auStack_7ffffffc + extraout_x15 * -2 + 0xffffffb) =
         *param_3 << (ulonglong)(uVar14 & 0x1f);
    *(uint *)(auStack_7ffffffe + uVar11 * 4 + lVar9 + 0x1fdc + 0x80000002) =
         uVar25 >> (ulonglong)(uVar1 & 0x1f) & (uVar19 ^ 0xffffffff);
    if (uVar11 != 0) {
      lVar12 = -1;
      do {
        uVar6 = uVar25 << (ulonglong)(uVar14 & 0x1f);
        uVar25 = *puVar24;
        *(uint *)(puVar26 + lVar12 * 4) =
             uVar25 >> (ulonglong)(uVar1 & 0x1f) & (uVar19 ^ 0xffffffff) | uVar6;
        lVar12 = lVar12 + -1;
        puVar24 = puVar24 + -1;
      } while (uVar23 + lVar12 != 0);
    }
    lVar12 = lVar9 + -0x24;
    puVar26 = puVar26 + uVar16 * -4;
    puVar24 = (uint *)((longlong)auStack_7ffffffc + uVar22 * 4 + lVar12 + 0x7ffffffc);
    uVar11 = (ulonglong)*puVar24;
    *(uint *)(auStack_7ffffffe + lVar9 + 0x80001fda) = *param_4 << (ulonglong)(uVar14 & 0x1f);
    lVar15 = uVar23 - uVar16;
    do {
      puVar2 = (ulonglong *)
               (auStack_7ffffffe + lVar15 * 4 + uVar22 * 4 + lVar9 + 0x1fdc + 0x7ffffffe);
      uVar23 = 0;
      if (uVar11 != 0) {
        uVar23 = *puVar2 / uVar11;
      }
      uVar16 = *puVar2 - uVar23 * uVar11;
      if (uVar22 == 0) {
        do {
          if (uVar23 >> 0x20 == 0) break;
          uVar16 = uVar16 + uVar11;
          uVar23 = uVar23 - 1;
        } while (uVar16 >> 0x20 == 0);
      }
      else {
        do {
          if ((uVar23 >> 0x20 == 0) &&
             (uVar23 * puVar24[-1] <= ((ulonglong)*(uint *)((longlong)puVar2 + -4) | uVar16 << 0x20)
             )) break;
          uVar16 = uVar16 + uVar11;
          uVar23 = uVar23 - 1;
        } while (uVar16 >> 0x20 == 0);
      }
      lVar18 = 0;
      lVar17 = 0;
      do {
        uVar16 = uVar23 * *(uint *)((longlong)auStack_7ffffffc + lVar17 * 4 + lVar12 + 0x7ffffffc);
        lVar18 = (ulonglong)*(uint *)(puVar26 + lVar17 * 4) - (lVar18 + (uVar16 & 0xffffffff));
        *(int *)(puVar26 + lVar17 * 4) = (int)lVar18;
        lVar17 = lVar17 + 1;
        lVar18 = (uVar16 >> 0x20) - (lVar18 >> 0x20);
      } while (uVar22 + 1 != lVar17);
      uVar25 = *(uint *)((longlong)puVar2 + 4);
      puVar10[lVar15] = (uint)uVar23;
      lVar18 = (ulonglong)uVar25 - lVar18;
      *(int *)((longlong)puVar2 + 4) = (int)lVar18;
      if (lVar18 < 0) {
        uVar16 = 0;
        lVar17 = 0;
        puVar10[lVar15] = (uint)uVar23 - 1;
        do {
          uVar23 = uVar16 + *(uint *)(puVar26 + lVar17 * 4) +
                   (ulonglong)
                   *(uint *)((longlong)auStack_7ffffffc + lVar17 * 4 + lVar12 + 0x7ffffffc);
          *(int *)(puVar26 + lVar17 * 4) = (int)uVar23;
          lVar17 = lVar17 + 1;
          uVar16 = uVar23 >> 0x20;
        } while (uVar22 + 1 != lVar17);
        *(int *)((longlong)puVar2 + 4) = *(int *)((longlong)puVar2 + 4) + (int)(uVar23 >> 0x20);
      }
      puVar26 = puVar26 + -4;
      bVar3 = lVar15 != 0;
      lVar15 = lVar15 + -1;
    } while (bVar3);
  }
LAB_180006b14:
  if ((int)(uVar4 ^ uVar5) < 0) {
    uVar25 = 1;
    do {
      uVar5 = ~*puVar10 + uVar25;
      uVar25 = (uint)CARRY4(~*puVar10,uVar25);
      uVar21 = uVar21 - 1;
      *puVar10 = uVar5;
      puVar10 = puVar10 + 1;
    } while (uVar21 != 0);
  }
  return;
}

