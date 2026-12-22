
/* WARNING: Removing unreachable block (ram,0x0023c3d0) */
/* WARNING: Removing unreachable block (ram,0x0023c820) */
/* WARNING: Removing unreachable block (ram,0x0023c5cc) */
/* WARNING: Removing unreachable block (ram,0x0023c414) */
/* WARNING: Removing unreachable block (ram,0x0023c67c) */

void * memmove(void *__dest,void *__src,size_t __n)

{
  undefined1 uVar1;
  undefined1 uVar2;
  undefined1 uVar3;
  undefined1 uVar4;
  undefined1 uVar5;
  undefined1 uVar6;
  undefined1 uVar7;
  undefined1 uVar8;
  undefined1 uVar9;
  undefined1 uVar10;
  undefined1 uVar11;
  undefined1 uVar12;
  undefined1 uVar13;
  undefined1 uVar14;
  undefined1 uVar15;
  undefined2 uVar16;
  undefined2 uVar17;
  undefined2 uVar18;
  undefined2 uVar19;
  undefined1 *puVar20;
  ulonglong uVar21;
  undefined1 *puVar22;
  longlong lVar23;
  ulonglong uVar24;
  longlong lVar25;
  ulonglong uVar26;
  
  uVar21 = (ulonglong)__n;
  if (uVar21 < 0x10) {
    if (3 < uVar21) {
      uVar24 = (ulonglong)(__n >> 1) & 4;
      lVar23 = uVar21 - 4;
      lVar25 = lVar23 - uVar24;
      uVar1 = *(undefined1 *)__src;
      uVar2 = *(undefined1 *)((longlong)__src + 1);
      uVar3 = *(undefined1 *)((longlong)__src + 2);
      uVar4 = *(undefined1 *)((longlong)__src + uVar24 + 1);
      uVar5 = *(undefined1 *)((longlong)__src + uVar24 + 2);
      uVar6 = *(undefined1 *)((longlong)__src + uVar24 + 3);
      uVar7 = *(undefined1 *)((longlong)__src + uVar24);
      uVar8 = *(undefined1 *)((longlong)__src + lVar25 + 1);
      uVar9 = *(undefined1 *)((longlong)__src + lVar25 + 2);
      uVar10 = *(undefined1 *)((longlong)__src + lVar25 + 3);
      uVar11 = *(undefined1 *)((longlong)__src + lVar25);
      uVar12 = *(undefined1 *)((longlong)__src + (uVar21 - 3));
      uVar13 = *(undefined1 *)((longlong)__src + (uVar21 - 1));
      uVar14 = *(undefined1 *)((longlong)__src + (uVar21 - 2));
      uVar15 = *(undefined1 *)((longlong)__src + lVar23);
      *(undefined1 *)((longlong)__dest + 3) = *(undefined1 *)((longlong)__src + 3);
      *(undefined1 *)((longlong)__dest + 2) = uVar3;
      *(undefined1 *)((longlong)__dest + 1) = uVar2;
      *(undefined1 *)__dest = uVar1;
      *(undefined1 *)((longlong)__dest + uVar24) = uVar7;
      *(undefined1 *)((longlong)__dest + uVar24 + 3) = uVar6;
      *(undefined1 *)((longlong)__dest + uVar24 + 2) = uVar5;
      *(undefined1 *)((longlong)__dest + uVar24 + 1) = uVar4;
      *(undefined1 *)((longlong)__dest + lVar25) = uVar11;
      *(undefined1 *)((longlong)__dest + lVar25 + 3) = uVar10;
      *(undefined1 *)((longlong)__dest + lVar25 + 2) = uVar9;
      *(undefined1 *)((longlong)__dest + lVar25 + 1) = uVar8;
      *(undefined1 *)((longlong)__dest + lVar23) = uVar15;
      *(undefined1 *)((longlong)__dest + (uVar21 - 2)) = uVar14;
      *(undefined1 *)((longlong)__dest + (uVar21 - 1)) = uVar13;
      *(undefined1 *)((longlong)__dest + (uVar21 - 3)) = uVar12;
      return __dest;
    }
    if (uVar21 != 0) {
      uVar1 = *(undefined1 *)((longlong)__src + (ulonglong)(__n >> 1));
      uVar2 = *(undefined1 *)((longlong)__src + (uVar21 - 1));
      *(undefined1 *)__dest = *(undefined1 *)__src;
      *(undefined1 *)((longlong)__dest + (ulonglong)(__n >> 1)) = uVar1;
      *(undefined1 *)((longlong)__dest + (uVar21 - 1)) = uVar2;
    }
    return __dest;
  }
  if (__dest <= __src) {
    uVar16 = *(undefined2 *)((longlong)__src + 6);
    uVar1 = *(undefined1 *)((longlong)__src + 5);
    uVar2 = *(undefined1 *)((longlong)__src + 4);
    uVar17 = *(undefined2 *)((longlong)__src + 2);
    uVar3 = *(undefined1 *)((longlong)__src + 1);
    uVar4 = *(undefined1 *)__src;
    uVar18 = *(undefined2 *)((longlong)__src + (uVar21 - 2));
    uVar5 = *(undefined1 *)((longlong)__src + (uVar21 - 3));
    uVar6 = *(undefined1 *)((longlong)__src + (uVar21 - 4));
    uVar19 = *(undefined2 *)((longlong)__src + (uVar21 - 6));
    uVar7 = *(undefined1 *)((longlong)__src + (uVar21 - 8));
    uVar8 = *(undefined1 *)((longlong)__src + (uVar21 - 7));
    lVar23 = 8 - ((ulonglong)__src & 7);
    uVar24 = uVar21 - lVar23 >> 3;
    do {
      uVar9 = *(undefined1 *)((longlong)__src + lVar23 + 1);
      uVar10 = *(undefined1 *)((longlong)__src + lVar23 + 2);
      uVar11 = *(undefined1 *)((longlong)__src + lVar23 + 3);
      uVar12 = *(undefined1 *)((longlong)__src + lVar23 + 4);
      uVar13 = *(undefined1 *)((longlong)__src + lVar23 + 7);
      uVar14 = *(undefined1 *)((longlong)__src + lVar23 + 6);
      uVar15 = *(undefined1 *)((longlong)__src + lVar23 + 5);
      *(undefined1 *)((longlong)__dest + lVar23) = *(undefined1 *)((longlong)__src + lVar23);
      *(undefined1 *)((longlong)__dest + lVar23 + 7) = uVar13;
      *(undefined1 *)((longlong)__dest + lVar23 + 6) = uVar14;
      *(undefined1 *)((longlong)__dest + lVar23 + 5) = uVar15;
      *(undefined1 *)((longlong)__dest + lVar23 + 4) = uVar12;
      *(undefined1 *)((longlong)__dest + lVar23 + 3) = uVar11;
      *(undefined1 *)((longlong)__dest + lVar23 + 2) = uVar10;
      *(undefined1 *)((longlong)__dest + lVar23 + 1) = uVar9;
      uVar24 = uVar24 - 1;
      lVar23 = lVar23 + 8;
    } while (uVar24 != 0);
    *(undefined1 *)((longlong)__dest + (uVar21 - 8)) = uVar7;
    *(char *)((longlong)__dest + (uVar21 - 1)) = (char)uVar18;
    *(char *)((longlong)__dest + (uVar21 - 2)) = (char)((ushort)uVar18 >> 8);
    *(undefined1 *)((longlong)__dest + (uVar21 - 3)) = uVar5;
    *(undefined1 *)((longlong)__dest + (uVar21 - 4)) = uVar6;
    *(char *)((longlong)__dest + (uVar21 - 5)) = (char)uVar19;
    *(char *)((longlong)__dest + (uVar21 - 6)) = (char)((ushort)uVar19 >> 8);
    *(undefined1 *)((longlong)__dest + (uVar21 - 7)) = uVar8;
    *(char *)((longlong)__dest + 6) = (char)((ushort)uVar16 >> 8);
    *(char *)((longlong)__dest + 7) = (char)uVar16;
    *(undefined1 *)((longlong)__dest + 4) = uVar2;
    *(undefined1 *)((longlong)__dest + 5) = uVar1;
    *(char *)((longlong)__dest + 2) = (char)((ushort)uVar17 >> 8);
    *(char *)((longlong)__dest + 3) = (char)uVar17;
    *(undefined1 *)__dest = uVar4;
    *(undefined1 *)((longlong)__dest + 1) = uVar3;
    return __dest;
  }
  uVar16 = *(undefined2 *)((longlong)__src + (uVar21 - 2));
  uVar1 = *(undefined1 *)((longlong)__src + (uVar21 - 3));
  uVar2 = *(undefined1 *)((longlong)__src + (uVar21 - 4));
  uVar17 = *(undefined2 *)((longlong)__src + (uVar21 - 6));
  uVar3 = *(undefined1 *)((longlong)__src + (uVar21 - 8));
  uVar4 = *(undefined1 *)((longlong)__src + (uVar21 - 7));
  uVar18 = *(undefined2 *)((longlong)__src + 6);
  uVar5 = *(undefined1 *)((longlong)__src + 5);
  uVar6 = *(undefined1 *)((longlong)__src + 4);
  uVar19 = *(undefined2 *)((longlong)__src + 2);
  uVar7 = *(undefined1 *)((longlong)__src + 1);
  uVar8 = *(undefined1 *)__src;
  uVar24 = uVar21 + (longlong)__dest & 0xfffffffffffffff8;
  uVar26 = uVar24 - (longlong)__dest >> 3;
  if (uVar26 != 0) {
    puVar20 = (undefined1 *)(uVar24 - 8);
    puVar22 = (undefined1 *)((longlong)__src + ((longlong)puVar20 - (longlong)__dest));
    do {
      uVar9 = *puVar22;
      uVar10 = puVar22[1];
      uVar11 = puVar22[2];
      uVar12 = puVar22[3];
      uVar13 = puVar22[6];
      uVar14 = puVar22[5];
      uVar15 = puVar22[4];
      puVar20[7] = puVar22[7];
      puVar20[6] = uVar13;
      puVar20[5] = uVar14;
      puVar20[4] = uVar15;
      puVar20[3] = uVar12;
      puVar20[2] = uVar11;
      puVar20[1] = uVar10;
      *puVar20 = uVar9;
      uVar26 = uVar26 - 1;
      puVar22 = puVar22 + -8;
      puVar20 = puVar20 + -8;
    } while (uVar26 != 0);
  }
  *(char *)((longlong)__dest + 7) = (char)uVar18;
  *(char *)((longlong)__dest + 6) = (char)((ushort)uVar18 >> 8);
  *(undefined1 *)((longlong)__dest + 5) = uVar5;
  *(undefined1 *)((longlong)__dest + 4) = uVar6;
  *(char *)((longlong)__dest + 3) = (char)uVar19;
  *(char *)((longlong)__dest + 2) = (char)((ushort)uVar19 >> 8);
  *(undefined1 *)((longlong)__dest + 1) = uVar7;
  *(undefined1 *)__dest = uVar8;
  *(undefined1 *)((longlong)__dest + (uVar21 - 8)) = uVar3;
  *(char *)((longlong)__dest + (uVar21 - 2)) = (char)((ushort)uVar16 >> 8);
  *(char *)((longlong)__dest + (uVar21 - 1)) = (char)uVar16;
  *(undefined1 *)((longlong)__dest + (uVar21 - 4)) = uVar2;
  *(undefined1 *)((longlong)__dest + (uVar21 - 3)) = uVar1;
  *(char *)((longlong)__dest + (uVar21 - 6)) = (char)((ushort)uVar17 >> 8);
  *(char *)((longlong)__dest + (uVar21 - 5)) = (char)uVar17;
  *(undefined1 *)((longlong)__dest + (uVar21 - 7)) = uVar4;
  return __dest;
}

