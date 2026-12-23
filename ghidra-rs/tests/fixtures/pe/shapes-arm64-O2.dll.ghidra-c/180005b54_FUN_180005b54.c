
void FUN_180005b54(undefined8 param_1,undefined8 param_2,int *param_3,undefined8 param_4,
                  ulonglong param_5)

{
  ulonglong *puVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  longlong lVar5;
  longlong lVar6;
  undefined4 *puVar7;
  int *piVar8;
  ulonglong uVar9;
  longlong lVar10;
  longlong lVar11;
  uint uVar12;
  ulonglong uVar13;
  undefined4 *puVar14;
  ulonglong uVar15;
  undefined1 *puVar16;
  uint uVar17;
  ulonglong uVar18;
  int *piVar19;
  int iVar20;
  uint *puVar21;
  uint uVar22;
  longlong extraout_x15;
  longlong lVar23;
  undefined1 auVar24 [16];
  undefined1 auStack_7ffffffe [2];
  ulonglong auStack_7ffffffc [268435453];
  
  auVar24 = FUN_1800047e4();
  piVar8 = auVar24._8_8_;
  puVar7 = auVar24._0_8_;
  lVar23 = extraout_x15 * -0x10;
  uVar12 = 1;
  if ((param_5 != 0) &&
     (uVar3 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_5 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar12 = uVar3 & 0x1ffff, (uVar3 & 0x1fff0) != 0)) {
    uVar12 = 0x10;
  }
  uVar3 = (uint)param_5 >> 3 & 0x1fff;
  if ((param_5 & 7) != 0) {
    uVar3 = uVar3 + 1;
  }
  uVar12 = (uVar3 + uVar12) - 1 & -uVar12;
  uVar18 = (ulonglong)(uVar12 >> 2) & 0x3fff;
  if ((uVar12 & 0xffff) != 0) {
    uVar13 = (ulonglong)uVar12 & 0xffff;
    puVar14 = puVar7;
    do {
      uVar13 = uVar13 - 4;
      *puVar14 = 0;
      puVar14 = puVar14 + 1;
    } while (uVar13 != 0);
  }
  uVar13 = uVar18 - 1;
  uVar15 = uVar18 - 1;
  uVar12 = piVar8[uVar13];
  if (uVar12 == 0) {
    uVar15 = uVar18 - 1;
    puVar21 = (uint *)(piVar8 + (uVar18 - 2));
    do {
      if (uVar15 == 0) {
        return;
      }
      uVar12 = *puVar21;
      uVar15 = uVar15 - 1;
      puVar21 = puVar21 + -1;
    } while (uVar12 == 0);
  }
  iVar20 = param_3[uVar13];
  if (iVar20 == 0) {
    piVar19 = param_3 + (uVar18 - 2);
    do {
      iVar20 = *piVar19;
      uVar13 = uVar13 - 1;
      piVar19 = piVar19 + -1;
    } while (iVar20 == 0);
  }
  if (uVar13 <= uVar15) {
    uVar17 = (uint)LZCOUNT(iVar20);
    iVar20 = (0x20 - uVar17) * 0x4000000;
    uVar3 = iVar20 >> 0x1a;
    if (uVar13 != 0) {
      if ((int)uVar3 < 0) {
        uVar18 = uVar13;
        do {
          uVar9 = uVar18 - 1;
          *(int *)((longlong)auStack_7ffffffc + uVar18 * 4 + lVar23 + 0x7ffffff8) =
               param_3[uVar18] << (ulonglong)(uVar17 & 0x1f);
          uVar18 = uVar9;
        } while (uVar9 != 0);
      }
      else {
        uVar22 = param_3[uVar13];
        uVar18 = uVar13;
        do {
          uVar4 = uVar22 << (ulonglong)(uVar17 & 0x1f);
          uVar22 = param_3[uVar18 - 1];
          uVar9 = uVar18 - 1;
          *(uint *)((longlong)auStack_7ffffffc + uVar18 * 4 + lVar23 + 0x7ffffff8) =
               uVar22 >> (ulonglong)(uVar3 & 0x1f) | uVar4;
          uVar18 = uVar9;
        } while (uVar9 != 0);
      }
    }
    lVar5 = lVar23 + 0x1ffc;
    *(int *)(auStack_7ffffffc + extraout_x15 * -2 + 0xfffffff) =
         *param_3 << (ulonglong)(uVar17 & 0x1f);
    *(uint *)(auStack_7ffffffe + uVar15 * 4 + lVar5 + 0x80000002) =
         uVar12 >> (ulonglong)(uVar3 & 0x1f) & (iVar20 >> 0x1f ^ 0xffffffffU);
    if (uVar15 != 0) {
      if ((int)uVar3 < 0) {
        uVar18 = uVar15;
        do {
          uVar9 = uVar18 - 1;
          *(int *)(auStack_7ffffffe + uVar18 * 4 + lVar23 + 0x80001ffa) =
               piVar8[uVar18] << (ulonglong)(uVar17 & 0x1f);
          uVar18 = uVar9;
        } while (uVar9 != 0);
      }
      else {
        uVar18 = uVar15;
        do {
          uVar22 = uVar12 << (ulonglong)(uVar17 & 0x1f);
          uVar12 = piVar8[uVar18 - 1];
          uVar9 = uVar18 - 1;
          *(uint *)(auStack_7ffffffe + uVar18 * 4 + lVar23 + 0x80001ffa) =
               uVar12 >> (ulonglong)(uVar3 & 0x1f) | uVar22;
          uVar18 = uVar9;
        } while (uVar9 != 0);
      }
    }
    lVar6 = lVar23 + -4;
    puVar21 = (uint *)((longlong)auStack_7ffffffc + uVar13 * 4 + lVar6 + 0x7ffffffc);
    uVar18 = (ulonglong)*puVar21;
    puVar16 = auStack_7ffffffe + uVar15 * 4 + uVar13 * -4 + lVar5 + 0x7ffffffe;
    *(int *)(auStack_7ffffffe + lVar23 + 0x80001ffa) = *piVar8 << (ulonglong)(uVar17 & 0x1f);
    lVar23 = uVar15 - uVar13;
    do {
      puVar1 = (ulonglong *)(auStack_7ffffffe + lVar23 * 4 + uVar13 * 4 + lVar5 + 0x7ffffffe);
      uVar15 = 0;
      if (uVar18 != 0) {
        uVar15 = *puVar1 / uVar18;
      }
      uVar9 = *puVar1 - uVar15 * uVar18;
      if (uVar13 == 0) {
        do {
          if (uVar15 >> 0x20 == 0) break;
          uVar9 = uVar9 + uVar18;
          uVar15 = uVar15 - 1;
        } while (uVar9 >> 0x20 == 0);
      }
      else {
        do {
          if ((uVar15 >> 0x20 == 0) &&
             (uVar15 * puVar21[-1] <= ((ulonglong)*(uint *)((longlong)puVar1 + -4) | uVar9 << 0x20))
             ) break;
          uVar9 = uVar9 + uVar18;
          uVar15 = uVar15 - 1;
        } while (uVar9 >> 0x20 == 0);
      }
      lVar11 = 0;
      lVar10 = 0;
      do {
        uVar9 = uVar15 * *(uint *)((longlong)auStack_7ffffffc + lVar10 * 4 + lVar6 + 0x7ffffffc);
        lVar11 = (ulonglong)*(uint *)(puVar16 + lVar10 * 4) - (lVar11 + (uVar9 & 0xffffffff));
        *(int *)(puVar16 + lVar10 * 4) = (int)lVar11;
        lVar10 = lVar10 + 1;
        lVar11 = (uVar9 >> 0x20) - (lVar11 >> 0x20);
      } while (uVar13 + 1 != lVar10);
      uVar12 = *(uint *)((longlong)puVar1 + 4);
      puVar7[lVar23] = (int)uVar15;
      lVar11 = (ulonglong)uVar12 - lVar11;
      *(int *)((longlong)puVar1 + 4) = (int)lVar11;
      if (lVar11 < 0) {
        uVar9 = 0;
        lVar10 = 0;
        puVar7[lVar23] = (int)uVar15 + -1;
        do {
          uVar15 = uVar9 + *(uint *)(puVar16 + lVar10 * 4) +
                   (ulonglong)
                   *(uint *)((longlong)auStack_7ffffffc + lVar10 * 4 + lVar6 + 0x7ffffffc);
          *(int *)(puVar16 + lVar10 * 4) = (int)uVar15;
          lVar10 = lVar10 + 1;
          uVar9 = uVar15 >> 0x20;
        } while (uVar13 + 1 != lVar10);
        *(int *)((longlong)puVar1 + 4) = *(int *)((longlong)puVar1 + 4) + (int)(uVar15 >> 0x20);
      }
      puVar16 = puVar16 + -4;
      bVar2 = lVar23 != 0;
      lVar23 = lVar23 + -1;
    } while (bVar2);
  }
  return;
}

