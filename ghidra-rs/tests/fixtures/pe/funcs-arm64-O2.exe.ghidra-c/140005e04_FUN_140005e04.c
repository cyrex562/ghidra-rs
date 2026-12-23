
void FUN_140005e04(undefined8 param_1,undefined8 param_2,uint *param_3,uint *param_4,
                  ulonglong param_5)

{
  ulonglong *puVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  ulonglong uVar6;
  longlong lVar7;
  uint *puVar8;
  ulonglong uVar9;
  uint *puVar10;
  ulonglong uVar11;
  longlong lVar12;
  longlong lVar13;
  ulonglong uVar14;
  uint uVar15;
  longlong lVar16;
  longlong lVar17;
  ulonglong uVar18;
  uint uVar19;
  ulonglong uVar20;
  uint uVar21;
  ulonglong uVar22;
  uint uVar23;
  uint uVar24;
  uint *puVar25;
  longlong extraout_x15;
  uint *puVar26;
  undefined1 *puVar27;
  undefined1 auVar28 [16];
  undefined1 auStack_7ffffffe [2];
  ulonglong auStack_7ffffffc [268435449];
  
  auVar28 = FUN_140004084();
  puVar25 = auVar28._8_8_;
  puVar8 = auVar28._0_8_;
  lVar7 = extraout_x15 * -0x10;
  uVar19 = 1;
  if ((param_5 != 0) &&
     (uVar3 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_5 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar19 = uVar3 & 0x1ffff, (uVar3 & 0x1fff0) != 0)) {
    uVar19 = 0x10;
  }
  uVar3 = (uint)param_5 >> 3 & 0x1fff;
  if ((param_5 & 7) != 0) {
    uVar3 = uVar3 + 1;
  }
  uVar19 = (uVar3 + uVar19) - 1 & -uVar19;
  uVar18 = (ulonglong)(uVar19 >> 2) & 0x3fff;
  uVar22 = (ulonglong)uVar19 & 0xffff;
  uVar20 = uVar18 - 1;
  uVar3 = puVar25[uVar20];
  uVar23 = param_3[uVar20];
  if (((int)uVar3 < 0) && ((uVar19 & 0xffff) != 0)) {
    uVar24 = 1;
    puVar10 = puVar25;
    puVar26 = param_4;
    uVar14 = uVar18;
    do {
      uVar21 = ~*puVar10 + uVar24;
      uVar24 = (uint)CARRY4(~*puVar10,uVar24);
      uVar14 = uVar14 - 1;
      *puVar26 = uVar21;
      puVar10 = puVar10 + 1;
      puVar26 = puVar26 + 1;
    } while (uVar14 != 0);
  }
  if ((int)uVar23 < 0) {
    puVar10 = (uint *)((longlong)param_4 + uVar22);
    if ((int)uVar22 == 0) {
      if (-1 < (int)uVar3) {
        param_4 = puVar25;
      }
      param_3 = puVar10;
      goto LAB_140005f30;
    }
    uVar23 = 1;
    uVar14 = uVar22;
    uVar11 = uVar18;
    do {
      uVar24 = *param_3;
      *(uint *)((longlong)param_4 + uVar14) = ~uVar24 + uVar23;
      uVar14 = uVar14 + 4;
      uVar23 = (uint)CARRY4(~uVar24,uVar23);
      uVar11 = uVar11 - 1;
      param_3 = param_3 + 1;
    } while (uVar11 != 0);
    if (-1 < (int)uVar3) {
      param_4 = puVar25;
    }
  }
  else {
    if (-1 < (int)uVar3) {
      param_4 = puVar25;
    }
    puVar10 = param_3;
    if ((int)uVar22 == 0) goto LAB_140005f30;
  }
  uVar14 = uVar22;
  puVar25 = puVar8;
  do {
    uVar14 = uVar14 - 4;
    *puVar25 = 0;
    param_3 = puVar10;
    puVar25 = puVar25 + 1;
  } while (uVar14 != 0);
LAB_140005f30:
  puVar27 = auStack_7ffffffe + uVar18 * 4 + lVar7 + 0x80001fda;
  puVar25 = param_4 + (uVar18 - 2);
  uVar14 = uVar18;
  while( true ) {
    uVar11 = uVar14 - 1;
    uVar23 = param_4[uVar11];
    if (uVar23 != 0) break;
    puVar27 = puVar27 + -4;
    puVar25 = puVar25 + -1;
    uVar14 = uVar11;
    if (uVar11 == 0) goto joined_r0x000140005f9c;
  }
  uVar24 = param_3[uVar20];
  uVar9 = uVar18;
  if (uVar24 == 0) {
    uVar20 = uVar18;
    do {
      uVar9 = uVar20;
      uVar24 = param_3[uVar9 - 2];
      uVar20 = uVar9 - 1;
    } while (uVar24 == 0);
    uVar20 = uVar9 - 2;
    uVar9 = uVar9 - 1;
  }
  if (uVar11 < uVar20) {
    if ((uVar19 & 0xffff) != 0) {
      uVar20 = 0;
      do {
        *(undefined1 *)((longlong)puVar8 + uVar20) = *(undefined1 *)((longlong)param_4 + uVar20);
        uVar20 = uVar20 + 1;
      } while (uVar20 < uVar22);
    }
  }
  else {
    uVar21 = (uint)LZCOUNT(uVar24);
    iVar5 = (0x20 - uVar21) * 0x4000000;
    uVar24 = iVar5 >> 0x1a;
    uVar19 = iVar5 >> 0x1f;
    if (uVar20 != 0) {
      uVar15 = param_3[uVar20];
      uVar22 = uVar20;
      do {
        uVar4 = uVar15 << (ulonglong)(uVar21 & 0x1f);
        uVar15 = param_3[uVar22 - 1];
        uVar6 = uVar22 - 1;
        *(uint *)((longlong)auStack_7ffffffc + uVar22 * 4 + lVar7 + 0x7fffffd8) =
             uVar15 >> (ulonglong)(uVar24 & 0x1f) & (uVar19 ^ 0xffffffff) | uVar4;
        uVar22 = uVar6;
      } while (uVar6 != 0);
    }
    *(uint *)(auStack_7ffffffc + extraout_x15 * -2 + 0xffffffb) =
         *param_3 << (ulonglong)(uVar21 & 0x1f);
    *(uint *)(auStack_7ffffffe + uVar11 * 4 + lVar7 + 0x1fdc + 0x80000002) =
         uVar23 >> (ulonglong)(uVar24 & 0x1f) & (uVar19 ^ 0xffffffff);
    if (uVar11 != 0) {
      lVar12 = -1;
      do {
        uVar15 = uVar23 << (ulonglong)(uVar21 & 0x1f);
        uVar23 = *puVar25;
        *(uint *)(puVar27 + lVar12 * 4) =
             uVar23 >> (ulonglong)(uVar24 & 0x1f) & (uVar19 ^ 0xffffffff) | uVar15;
        lVar12 = lVar12 + -1;
        puVar25 = puVar25 + -1;
      } while (uVar14 + lVar12 != 0);
    }
    lVar12 = lVar7 + -0x24;
    puVar27 = puVar27 + uVar9 * -4;
    puVar25 = (uint *)((longlong)auStack_7ffffffc + uVar20 * 4 + lVar12 + 0x7ffffffc);
    uVar22 = (ulonglong)*puVar25;
    *(uint *)(auStack_7ffffffe + lVar7 + 0x80001fda) = *param_4 << (ulonglong)(uVar21 & 0x1f);
    lVar13 = uVar14 - uVar9;
    do {
      puVar1 = (ulonglong *)
               (auStack_7ffffffe + lVar13 * 4 + uVar20 * 4 + lVar7 + 0x1fdc + 0x7ffffffe);
      uVar14 = 0;
      if (uVar22 != 0) {
        uVar14 = *puVar1 / uVar22;
      }
      uVar11 = *puVar1 - uVar14 * uVar22;
      if (uVar20 == 0) {
        do {
          if (uVar14 >> 0x20 == 0) break;
          uVar11 = uVar11 + uVar22;
          uVar14 = uVar14 - 1;
        } while (uVar11 >> 0x20 == 0);
      }
      else {
        do {
          if ((uVar14 >> 0x20 == 0) &&
             (uVar14 * puVar25[-1] <= ((ulonglong)*(uint *)((longlong)puVar1 + -4) | uVar11 << 0x20)
             )) break;
          uVar11 = uVar11 + uVar22;
          uVar14 = uVar14 - 1;
        } while (uVar11 >> 0x20 == 0);
      }
      lVar17 = 0;
      lVar16 = 0;
      do {
        uVar11 = uVar14 * *(uint *)((longlong)auStack_7ffffffc + lVar16 * 4 + lVar12 + 0x7ffffffc);
        lVar17 = (ulonglong)*(uint *)(puVar27 + lVar16 * 4) - (lVar17 + (uVar11 & 0xffffffff));
        *(int *)(puVar27 + lVar16 * 4) = (int)lVar17;
        lVar16 = lVar16 + 1;
        lVar17 = (uVar11 >> 0x20) - (lVar17 >> 0x20);
      } while (uVar20 + 1 != lVar16);
      lVar17 = (ulonglong)*(uint *)((longlong)puVar1 + 4) - lVar17;
      *(int *)((longlong)puVar1 + 4) = (int)lVar17;
      if (lVar17 < 0) {
        uVar14 = 0;
        lVar16 = 0;
        do {
          uVar11 = uVar14 + *(uint *)(puVar27 + lVar16 * 4) +
                   (ulonglong)
                   *(uint *)((longlong)auStack_7ffffffc + lVar16 * 4 + lVar12 + 0x7ffffffc);
          *(int *)(puVar27 + lVar16 * 4) = (int)uVar11;
          lVar16 = lVar16 + 1;
          uVar14 = uVar11 >> 0x20;
        } while (uVar20 + 1 != lVar16);
        *(int *)((longlong)puVar1 + 4) = *(int *)((longlong)puVar1 + 4) + (int)(uVar11 >> 0x20);
      }
      puVar27 = puVar27 + -4;
      bVar2 = lVar13 != 0;
      lVar13 = lVar13 + -1;
    } while (bVar2);
    uVar23 = *(uint *)(auStack_7ffffffe + lVar7 + 0x80001fda);
    lVar12 = uVar20 + 1;
    puVar25 = (uint *)(auStack_7ffffffe + lVar7 + 0x80001fde);
    puVar10 = puVar8;
    do {
      uVar15 = uVar23 >> (ulonglong)(uVar21 & 0x1f);
      uVar23 = *puVar25;
      lVar12 = lVar12 + -1;
      *puVar10 = uVar23 << (ulonglong)(uVar24 & 0x1f) & (uVar19 ^ 0xffffffff) | uVar15;
      puVar25 = puVar25 + 1;
      puVar10 = puVar10 + 1;
    } while (lVar12 != 0);
    puVar8[uVar20] =
         *(uint *)(auStack_7ffffffe + uVar20 * 4 + lVar7 + 0x80001fda) >> (ulonglong)(uVar21 & 0x1f)
    ;
  }
joined_r0x000140005f9c:
  if ((int)uVar3 < 0) {
    uVar19 = 1;
    do {
      uVar3 = ~*puVar8 + uVar19;
      uVar19 = (uint)CARRY4(~*puVar8,uVar19);
      uVar18 = uVar18 - 1;
      *puVar8 = uVar3;
      puVar8 = puVar8 + 1;
    } while (uVar18 != 0);
  }
  return;
}

