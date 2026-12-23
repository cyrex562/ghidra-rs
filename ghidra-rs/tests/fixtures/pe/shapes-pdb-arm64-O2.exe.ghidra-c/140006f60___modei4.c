
undefined1 __modei4(uchar *param_1,uchar *param_2,uchar *param_3,ulong64 param_4)

{
  ulonglong *puVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  longlong lVar6;
  longlong lVar7;
  byte bVar8;
  uint *puVar9;
  uint *puVar10;
  uint *extraout_x1;
  longlong lVar11;
  ulonglong uVar12;
  longlong lVar13;
  longlong lVar14;
  ulonglong uVar15;
  uint uVar16;
  ulonglong uVar17;
  uint uVar18;
  ulonglong uVar19;
  uint uVar20;
  uint uVar21;
  longlong lVar22;
  uint uVar23;
  longlong extraout_x15;
  ulonglong uVar24;
  undefined1 *puVar25;
  uint *puVar26;
  undefined1 auStack_7ffffffe [2];
  ulonglong auStack_7ffffffc [268435451];
  uint uStack_4;
  
  bVar8 = ___chkstk_ms();
  puVar9 = (uint *)(ulonglong)bVar8;
  lVar6 = extraout_x15 * -0x10;
  uVar16 = 1;
  if ((param_4 != 0) &&
     (uVar3 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_4 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar16 = uVar3 & 0x1ffff, (uVar3 & 0x1fff0) != 0)) {
    uVar16 = 0x10;
  }
  uVar3 = (uint)param_4 >> 3 & 0x1fff;
  if ((param_4 & 7) != 0) {
    uVar3 = uVar3 + 1;
  }
  uVar16 = (uVar3 + uVar16) - 1 & -uVar16;
  uVar15 = (ulonglong)(uVar16 >> 2) & 0x3fff;
  uVar19 = (ulonglong)uVar16 & 0xffff;
  uVar17 = uVar15 - 1;
  uVar3 = extraout_x1[uVar17];
  uVar20 = *(uint *)((longlong)param_3 + uVar17 * 4);
  if (((int)uVar3 < 0) && ((uVar16 & 0xffff) != 0)) {
    uVar21 = 1;
    puVar10 = extraout_x1;
    uVar24 = uVar15;
    do {
      uVar18 = ~*puVar10 + uVar21;
      uVar21 = (uint)CARRY4(~*puVar10,uVar21);
      uVar24 = uVar24 - 1;
      *puVar10 = uVar18;
      puVar10 = puVar10 + 1;
    } while (uVar24 != 0);
  }
  if (((int)uVar20 < 0) && ((int)uVar19 != 0)) {
    uVar20 = 1;
    puVar10 = (uint *)param_3;
    uVar24 = uVar15;
    do {
      uVar21 = ~*puVar10 + uVar20;
      uVar20 = (uint)CARRY4(~*puVar10,uVar20);
      uVar24 = uVar24 - 1;
      *puVar10 = uVar21;
      puVar10 = puVar10 + 1;
    } while (uVar24 != 0);
  }
  else if ((int)uVar19 == 0) goto LAB_140007068;
  uVar24 = uVar19;
  puVar10 = puVar9;
  do {
    uVar24 = uVar24 - 4;
    *puVar10 = 0;
    puVar10 = puVar10 + 1;
  } while (uVar24 != 0);
LAB_140007068:
  uVar20 = extraout_x1[uVar17];
  uVar24 = uVar15 - 1;
  if (uVar20 == 0) {
    uVar24 = uVar15 - 1;
    puVar10 = extraout_x1 + (uVar15 - 2);
    do {
      if (uVar24 == 0) goto joined_r0x0001400072e0;
      uVar20 = *puVar10;
      uVar24 = uVar24 - 1;
      puVar10 = puVar10 + -1;
    } while (uVar20 == 0);
  }
  uVar21 = *(uint *)((longlong)param_3 + uVar17 * 4);
  if (uVar21 == 0) {
    puVar10 = (uint *)((longlong)param_3 + (uVar15 - 2) * 4);
    do {
      uVar21 = *puVar10;
      uVar17 = uVar17 - 1;
      puVar10 = puVar10 + -1;
    } while (uVar21 == 0);
  }
  if (uVar24 < uVar17) {
    if ((uVar16 & 0xffff) != 0) {
      uVar17 = 0;
      do {
        *(undefined1 *)((longlong)puVar9 + uVar17) = *(undefined1 *)((longlong)extraout_x1 + uVar17)
        ;
        uVar17 = uVar17 + 1;
      } while (uVar17 < uVar19);
    }
  }
  else {
    uVar18 = (uint)LZCOUNT(uVar21);
    iVar5 = (0x20 - uVar18) * 0x4000000;
    uVar21 = iVar5 >> 0x1a;
    uVar16 = iVar5 >> 0x1f;
    if (uVar17 != 0) {
      uVar23 = *(uint *)((longlong)param_3 + uVar17 * 4);
      uVar19 = uVar17;
      do {
        uVar4 = uVar23 << (ulonglong)(uVar18 & 0x1f);
        uVar23 = *(uint *)((longlong)param_3 + (uVar19 - 1) * 4);
        uVar12 = uVar19 - 1;
        *(uint *)((longlong)auStack_7ffffffc + uVar19 * 4 + lVar6 + 0x7fffffe8) =
             uVar23 >> (ulonglong)(uVar21 & 0x1f) & (uVar16 ^ 0xffffffff) | uVar4;
        uVar19 = uVar12;
      } while (uVar12 != 0);
    }
    lVar22 = lVar6 + 0x1fec;
    *(uint *)(auStack_7ffffffc + extraout_x15 * -2 + 0xffffffd) =
         *(uint *)param_3 << (ulonglong)(uVar18 & 0x1f);
    *(uint *)(auStack_7ffffffe + uVar24 * 4 + lVar22 + 0x80000002) =
         uVar20 >> (ulonglong)(uVar21 & 0x1f) & (uVar16 ^ 0xffffffff);
    if (uVar24 != 0) {
      uVar19 = uVar24;
      do {
        uVar23 = uVar20 << (ulonglong)(uVar18 & 0x1f);
        uVar20 = extraout_x1[uVar19 - 1];
        uVar12 = uVar19 - 1;
        *(uint *)(auStack_7ffffffe + uVar19 * 4 + lVar22 + 0x7ffffffe) =
             uVar20 >> (ulonglong)(uVar21 & 0x1f) & (uVar16 ^ 0xffffffff) | uVar23;
        uVar19 = uVar12;
      } while (uVar12 != 0);
    }
    lVar7 = lVar6 + -0x14;
    puVar10 = (uint *)((longlong)auStack_7ffffffc + uVar17 * 4 + lVar7 + 0x7ffffffc);
    uVar19 = (ulonglong)*puVar10;
    puVar25 = auStack_7ffffffe + uVar24 * 4 + uVar17 * -4 + lVar22 + 0x7ffffffe;
    *(uint *)(auStack_7ffffffe + lVar6 + 0x80001fea) = *extraout_x1 << (ulonglong)(uVar18 & 0x1f);
    lVar11 = uVar24 - uVar17;
    do {
      puVar1 = (ulonglong *)(auStack_7ffffffe + lVar11 * 4 + uVar17 * 4 + lVar22 + 0x7ffffffe);
      uVar24 = 0;
      if (uVar19 != 0) {
        uVar24 = *puVar1 / uVar19;
      }
      uVar12 = *puVar1 - uVar24 * uVar19;
      if (uVar17 == 0) {
        do {
          if (uVar24 >> 0x20 == 0) break;
          uVar12 = uVar12 + uVar19;
          uVar24 = uVar24 - 1;
        } while (uVar12 >> 0x20 == 0);
      }
      else {
        do {
          if ((uVar24 >> 0x20 == 0) &&
             (uVar24 * puVar10[-1] <= ((ulonglong)*(uint *)((longlong)puVar1 + -4) | uVar12 << 0x20)
             )) break;
          uVar12 = uVar12 + uVar19;
          uVar24 = uVar24 - 1;
        } while (uVar12 >> 0x20 == 0);
      }
      lVar14 = 0;
      lVar13 = 0;
      do {
        uVar12 = uVar24 * *(uint *)((longlong)auStack_7ffffffc + lVar13 * 4 + lVar7 + 0x7ffffffc);
        lVar14 = (ulonglong)*(uint *)(puVar25 + lVar13 * 4) - (lVar14 + (uVar12 & 0xffffffff));
        *(int *)(puVar25 + lVar13 * 4) = (int)lVar14;
        lVar13 = lVar13 + 1;
        lVar14 = (uVar12 >> 0x20) - (lVar14 >> 0x20);
      } while (uVar17 + 1 != lVar13);
      lVar14 = (ulonglong)*(uint *)((longlong)puVar1 + 4) - lVar14;
      *(int *)((longlong)puVar1 + 4) = (int)lVar14;
      if (lVar14 < 0) {
        uVar24 = 0;
        lVar13 = 0;
        do {
          uVar12 = uVar24 + *(uint *)(puVar25 + lVar13 * 4) +
                   (ulonglong)
                   *(uint *)((longlong)auStack_7ffffffc + lVar13 * 4 + lVar7 + 0x7ffffffc);
          *(int *)(puVar25 + lVar13 * 4) = (int)uVar12;
          lVar13 = lVar13 + 1;
          uVar24 = uVar12 >> 0x20;
        } while (uVar17 + 1 != lVar13);
        *(int *)((longlong)puVar1 + 4) = *(int *)((longlong)puVar1 + 4) + (int)(uVar12 >> 0x20);
      }
      puVar25 = puVar25 + -4;
      bVar2 = lVar11 != 0;
      lVar11 = lVar11 + -1;
    } while (bVar2);
    uVar20 = *(uint *)(auStack_7ffffffe + lVar6 + 0x80001fea);
    lVar22 = uVar17 + 1;
    puVar10 = (uint *)(auStack_7ffffffe + lVar6 + 0x80001fee);
    puVar26 = puVar9;
    do {
      uVar23 = uVar20 >> (ulonglong)(uVar18 & 0x1f);
      uVar20 = *puVar10;
      lVar22 = lVar22 + -1;
      *puVar26 = uVar20 << (ulonglong)(uVar21 & 0x1f) & (uVar16 ^ 0xffffffff) | uVar23;
      puVar10 = puVar10 + 1;
      puVar26 = puVar26 + 1;
    } while (lVar22 != 0);
    puVar9[uVar17] =
         *(uint *)(auStack_7ffffffe + uVar17 * 4 + lVar6 + 0x80001fea) >> (ulonglong)(uVar18 & 0x1f)
    ;
  }
joined_r0x0001400072e0:
  if ((int)uVar3 < 0) {
    uVar16 = 1;
    puVar10 = puVar9;
    do {
      uVar3 = ~*puVar10 + uVar16;
      uVar16 = (uint)CARRY4(~*puVar10,uVar16);
      uVar15 = uVar15 - 1;
      puVar9 = puVar10 + 1;
      *puVar10 = uVar3;
      puVar10 = puVar9;
    } while (uVar15 != 0);
  }
  return (char)puVar9;
}

