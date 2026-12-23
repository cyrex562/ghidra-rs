
byte __umodei5(uchar *param_1,uchar *param_2,uchar *param_3,uchar *param_4,ulong64 param_5)

{
  ulonglong *puVar1;
  bool bVar2;
  uint uVar3;
  longlong lVar4;
  longlong lVar5;
  byte bVar6;
  uint *puVar7;
  int *extraout_x1;
  longlong lVar8;
  ulonglong uVar9;
  longlong lVar10;
  longlong lVar11;
  uint uVar12;
  ulonglong uVar13;
  uint uVar14;
  ulonglong uVar15;
  int *piVar16;
  longlong lVar17;
  ulonglong uVar18;
  undefined1 *puVar19;
  uint *puVar20;
  uint uVar21;
  uint *puVar22;
  int iVar23;
  uint uVar24;
  longlong extraout_x15;
  undefined1 auStack_7ffffffe [2];
  ulonglong auStack_7ffffffc [268435453];
  
  bVar6 = ___chkstk_ms();
  puVar7 = (uint *)(ulonglong)bVar6;
  lVar4 = extraout_x15 * -0x10;
  uVar12 = 1;
  if ((param_5 != 0) &&
     (uVar21 = 1 << (ulonglong)
                    (0x20U - (int)LZCOUNT(((uint)param_5 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar12 = uVar21 & 0x1ffff, (uVar21 & 0x1fff0) != 0)) {
    uVar12 = 0x10;
  }
  uVar21 = (uint)param_5 >> 3 & 0x1fff;
  if ((param_5 & 7) != 0) {
    uVar21 = uVar21 + 1;
  }
  uVar12 = (uVar21 + uVar12) - 1 & -uVar12;
  uVar15 = (ulonglong)(uVar12 >> 2) & 0x3fff;
  if ((uVar12 & 0xffff) != 0) {
    uVar13 = (ulonglong)uVar12 & 0xffff;
    puVar20 = puVar7;
    do {
      uVar13 = uVar13 - 4;
      *puVar20 = 0;
      puVar20 = puVar20 + 1;
    } while (uVar13 != 0);
  }
  uVar13 = uVar15 - 1;
  uVar18 = uVar15 - 1;
  uVar21 = extraout_x1[uVar13];
  if (uVar21 == 0) {
    uVar18 = uVar15 - 1;
    puVar20 = (uint *)(extraout_x1 + (uVar15 - 2));
    do {
      if (uVar18 == 0) {
        return bVar6;
      }
      uVar21 = *puVar20;
      uVar18 = uVar18 - 1;
      puVar20 = puVar20 + -1;
    } while (uVar21 == 0);
  }
  iVar23 = *(int *)((longlong)param_3 + uVar13 * 4);
  if (iVar23 == 0) {
    piVar16 = (int *)((longlong)param_3 + (uVar15 - 2) * 4);
    do {
      iVar23 = *piVar16;
      uVar13 = uVar13 - 1;
      piVar16 = piVar16 + -1;
    } while (iVar23 == 0);
  }
  if (uVar18 < uVar13) {
    if ((uVar12 & 0xffff) != 0) {
      uVar15 = 0;
      do {
        *(undefined1 *)((longlong)puVar7 + uVar15) = *(undefined1 *)((longlong)extraout_x1 + uVar15)
        ;
        uVar15 = uVar15 + 1;
      } while (uVar15 < ((ulonglong)uVar12 & 0xffff));
    }
  }
  else {
    uVar14 = (uint)LZCOUNT(iVar23);
    iVar23 = (0x20 - uVar14) * 0x4000000;
    uVar12 = iVar23 >> 0x1a;
    if (uVar13 != 0) {
      if ((int)uVar12 < 0) {
        uVar15 = uVar13;
        do {
          uVar9 = uVar15 - 1;
          *(int *)((longlong)auStack_7ffffffc + uVar15 * 4 + lVar4 + 0x7ffffff8) =
               *(int *)((longlong)param_3 + uVar15 * 4) << (ulonglong)(uVar14 & 0x1f);
          uVar15 = uVar9;
        } while (uVar9 != 0);
      }
      else {
        uVar24 = *(uint *)((longlong)param_3 + uVar13 * 4);
        uVar15 = uVar13;
        do {
          uVar3 = uVar24 << (ulonglong)(uVar14 & 0x1f);
          uVar24 = *(uint *)((longlong)param_3 + (uVar15 - 1) * 4);
          uVar9 = uVar15 - 1;
          *(uint *)((longlong)auStack_7ffffffc + uVar15 * 4 + lVar4 + 0x7ffffff8) =
               uVar24 >> (ulonglong)(uVar12 & 0x1f) | uVar3;
          uVar15 = uVar9;
        } while (uVar9 != 0);
      }
    }
    lVar17 = lVar4 + 0x1ffc;
    *(int *)(auStack_7ffffffc + extraout_x15 * -2 + 0xfffffff) =
         *(int *)param_3 << (ulonglong)(uVar14 & 0x1f);
    *(uint *)(auStack_7ffffffe + uVar18 * 4 + lVar17 + 0x80000002) =
         uVar21 >> (ulonglong)(uVar12 & 0x1f) & (iVar23 >> 0x1f ^ 0xffffffffU);
    if (uVar18 != 0) {
      if ((int)uVar12 < 0) {
        uVar15 = uVar18;
        do {
          uVar9 = uVar15 - 1;
          *(int *)(auStack_7ffffffe + uVar15 * 4 + lVar4 + 0x80001ffa) =
               extraout_x1[uVar15] << (ulonglong)(uVar14 & 0x1f);
          uVar15 = uVar9;
        } while (uVar9 != 0);
      }
      else {
        uVar15 = uVar18;
        do {
          uVar24 = uVar21 << (ulonglong)(uVar14 & 0x1f);
          uVar21 = extraout_x1[uVar15 - 1];
          uVar9 = uVar15 - 1;
          *(uint *)(auStack_7ffffffe + uVar15 * 4 + lVar4 + 0x80001ffa) =
               uVar21 >> (ulonglong)(uVar12 & 0x1f) | uVar24;
          uVar15 = uVar9;
        } while (uVar9 != 0);
      }
    }
    lVar5 = lVar4 + -4;
    puVar20 = (uint *)((longlong)auStack_7ffffffc + uVar13 * 4 + lVar5 + 0x7ffffffc);
    uVar15 = (ulonglong)*puVar20;
    puVar19 = auStack_7ffffffe + uVar18 * 4 + uVar13 * -4 + lVar17 + 0x7ffffffe;
    *(int *)(auStack_7ffffffe + lVar4 + 0x80001ffa) = *extraout_x1 << (ulonglong)(uVar14 & 0x1f);
    lVar8 = uVar18 - uVar13;
    do {
      puVar1 = (ulonglong *)(auStack_7ffffffe + lVar8 * 4 + uVar13 * 4 + lVar17 + 0x7ffffffe);
      uVar18 = 0;
      if (uVar15 != 0) {
        uVar18 = *puVar1 / uVar15;
      }
      uVar9 = *puVar1 - uVar18 * uVar15;
      if (uVar13 == 0) {
        do {
          if (uVar18 >> 0x20 == 0) break;
          uVar9 = uVar9 + uVar15;
          uVar18 = uVar18 - 1;
        } while (uVar9 >> 0x20 == 0);
      }
      else {
        do {
          if ((uVar18 >> 0x20 == 0) &&
             (uVar18 * puVar20[-1] <= ((ulonglong)*(uint *)((longlong)puVar1 + -4) | uVar9 << 0x20))
             ) break;
          uVar9 = uVar9 + uVar15;
          uVar18 = uVar18 - 1;
        } while (uVar9 >> 0x20 == 0);
      }
      lVar11 = 0;
      lVar10 = 0;
      do {
        uVar9 = uVar18 * *(uint *)((longlong)auStack_7ffffffc + lVar10 * 4 + lVar5 + 0x7ffffffc);
        lVar11 = (ulonglong)*(uint *)(puVar19 + lVar10 * 4) - (lVar11 + (uVar9 & 0xffffffff));
        *(int *)(puVar19 + lVar10 * 4) = (int)lVar11;
        lVar10 = lVar10 + 1;
        lVar11 = (uVar9 >> 0x20) - (lVar11 >> 0x20);
      } while (uVar13 + 1 != lVar10);
      lVar11 = (ulonglong)*(uint *)((longlong)puVar1 + 4) - lVar11;
      *(int *)((longlong)puVar1 + 4) = (int)lVar11;
      if (lVar11 < 0) {
        uVar18 = 0;
        lVar10 = 0;
        do {
          uVar9 = uVar18 + *(uint *)(puVar19 + lVar10 * 4) +
                  (ulonglong)*(uint *)((longlong)auStack_7ffffffc + lVar10 * 4 + lVar5 + 0x7ffffffc)
          ;
          *(int *)(puVar19 + lVar10 * 4) = (int)uVar9;
          lVar10 = lVar10 + 1;
          uVar18 = uVar9 >> 0x20;
        } while (uVar13 + 1 != lVar10);
        *(int *)((longlong)puVar1 + 4) = *(int *)((longlong)puVar1 + 4) + (int)(uVar9 >> 0x20);
      }
      puVar19 = puVar19 + -4;
      bVar2 = lVar8 != 0;
      lVar8 = lVar8 + -1;
    } while (bVar2);
    if ((int)uVar12 < 0) {
      lVar17 = uVar13 + 1;
      puVar20 = (uint *)(auStack_7ffffffe + lVar4 + 0x80001ffa);
      puVar22 = puVar7;
      do {
        lVar17 = lVar17 + -1;
        *puVar22 = *puVar20 >> (ulonglong)(uVar14 & 0x1f);
        puVar20 = puVar20 + 1;
        puVar22 = puVar22 + 1;
      } while (lVar17 != 0);
    }
    else {
      uVar21 = *(uint *)(auStack_7ffffffe + lVar4 + 0x80001ffa);
      lVar17 = uVar13 + 1;
      puVar20 = (uint *)(auStack_7ffffffe + lVar4 + 0x80001ffe);
      puVar22 = puVar7;
      do {
        uVar24 = uVar21 >> (ulonglong)(uVar14 & 0x1f);
        uVar21 = *puVar20;
        lVar17 = lVar17 + -1;
        *puVar22 = uVar21 << (ulonglong)(uVar12 & 0x1f) | uVar24;
        puVar20 = puVar20 + 1;
        puVar22 = puVar22 + 1;
      } while (lVar17 != 0);
    }
    puVar7[uVar13] =
         *(uint *)(auStack_7ffffffe + uVar13 * 4 + lVar4 + 0x80001ffa) >> (ulonglong)(uVar14 & 0x1f)
    ;
  }
  return bVar6;
}

