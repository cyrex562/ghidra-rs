
/* WARNING: Removing unreachable block (ram,0x0043f6c8) */
/* WARNING: Removing unreachable block (ram,0x0043f8bc) */
/* WARNING: Removing unreachable block (ram,0x0043f70c) */
/* WARNING: Removing unreachable block (ram,0x0043f80c) */

void * memcpy(void *__dest,void *__src,size_t __n)

{
  undefined1 uVar1;
  undefined1 uVar2;
  undefined1 uVar3;
  undefined1 uVar4;
  undefined1 uVar5;
  undefined1 uVar6;
  undefined1 uVar7;
  ulonglong uVar8;
  longlong lVar9;
  undefined1 *puVar10;
  ulonglong uVar11;
  undefined1 *puVar12;
  longlong lVar13;
  
  uVar8 = (ulonglong)__n;
  if (0xf < uVar8) {
    uVar1 = *(undefined1 *)__src;
    uVar2 = *(undefined1 *)((longlong)__src + 1);
    uVar7 = *(undefined1 *)((longlong)__src + 2);
    uVar3 = *(undefined1 *)((longlong)__src + 3);
    uVar4 = *(undefined1 *)((longlong)__src + 6);
    uVar5 = *(undefined1 *)((longlong)__src + 5);
    uVar6 = *(undefined1 *)((longlong)__src + 4);
    *(undefined1 *)((longlong)__dest + 7) = *(undefined1 *)((longlong)__src + 7);
    *(undefined1 *)((longlong)__dest + 6) = uVar4;
    *(undefined1 *)((longlong)__dest + 5) = uVar5;
    *(undefined1 *)((longlong)__dest + 4) = uVar6;
    *(undefined1 *)((longlong)__dest + 3) = uVar3;
    *(undefined1 *)((longlong)__dest + 2) = uVar7;
    *(undefined1 *)((longlong)__dest + 1) = uVar2;
    *(undefined1 *)__dest = uVar1;
    lVar9 = 8 - ((ulonglong)__src & 7);
    puVar10 = (undefined1 *)((longlong)__dest + lVar9);
    puVar12 = (undefined1 *)((longlong)__src + lVar9);
    uVar11 = uVar8 - lVar9 >> 3;
    do {
      uVar1 = *puVar12;
      uVar2 = puVar12[1];
      uVar7 = puVar12[2];
      uVar3 = puVar12[3];
      uVar4 = puVar12[6];
      uVar5 = puVar12[5];
      uVar6 = puVar12[4];
      puVar10[7] = puVar12[7];
      puVar10[6] = uVar4;
      puVar10[5] = uVar5;
      puVar10[4] = uVar6;
      puVar10[3] = uVar3;
      puVar10[2] = uVar7;
      puVar10[1] = uVar2;
      *puVar10 = uVar1;
      uVar11 = uVar11 - 1;
      puVar12 = puVar12 + 8;
      puVar10 = puVar10 + 8;
    } while (uVar11 != 0);
    uVar1 = *(undefined1 *)((longlong)__src + (uVar8 - 7));
    uVar2 = *(undefined1 *)((longlong)__src + (uVar8 - 6));
    uVar7 = *(undefined1 *)((longlong)__src + (uVar8 - 5));
    uVar3 = *(undefined1 *)((longlong)__src + (uVar8 - 4));
    uVar4 = *(undefined1 *)((longlong)__src + (uVar8 - 1));
    uVar5 = *(undefined1 *)((longlong)__src + (uVar8 - 2));
    uVar6 = *(undefined1 *)((longlong)__src + (uVar8 - 3));
    *(undefined1 *)((longlong)__dest + (uVar8 - 8)) = *(undefined1 *)((longlong)__src + (uVar8 - 8))
    ;
    *(undefined1 *)((longlong)__dest + (uVar8 - 1)) = uVar4;
    *(undefined1 *)((longlong)__dest + (uVar8 - 2)) = uVar5;
    *(undefined1 *)((longlong)__dest + (uVar8 - 3)) = uVar6;
    *(undefined1 *)((longlong)__dest + (uVar8 - 4)) = uVar3;
    *(undefined1 *)((longlong)__dest + (uVar8 - 5)) = uVar7;
    *(undefined1 *)((longlong)__dest + (uVar8 - 6)) = uVar2;
    *(undefined1 *)((longlong)__dest + (uVar8 - 7)) = uVar1;
    return __dest;
  }
  if (3 < uVar8) {
    uVar11 = (ulonglong)(__n >> 1) & 4;
    lVar9 = uVar8 - 4;
    lVar13 = lVar9 - uVar11;
    uVar1 = *(undefined1 *)((longlong)__src + 2);
    uVar2 = *(undefined1 *)((longlong)__src + 1);
    uVar7 = *(undefined1 *)__src;
    *(undefined1 *)((longlong)__dest + 3) = *(undefined1 *)((longlong)__src + 3);
    *(undefined1 *)((longlong)__dest + 2) = uVar1;
    *(undefined1 *)((longlong)__dest + 1) = uVar2;
    *(undefined1 *)__dest = uVar7;
    uVar1 = *(undefined1 *)((longlong)__src + uVar11 + 3);
    uVar2 = *(undefined1 *)((longlong)__src + uVar11 + 2);
    uVar7 = *(undefined1 *)((longlong)__src + uVar11 + 1);
    *(undefined1 *)((longlong)__dest + uVar11) = *(undefined1 *)((longlong)__src + uVar11);
    *(undefined1 *)((longlong)__dest + uVar11 + 3) = uVar1;
    *(undefined1 *)((longlong)__dest + uVar11 + 2) = uVar2;
    *(undefined1 *)((longlong)__dest + uVar11 + 1) = uVar7;
    uVar1 = *(undefined1 *)((longlong)__src + lVar13 + 3);
    uVar2 = *(undefined1 *)((longlong)__src + lVar13 + 2);
    uVar7 = *(undefined1 *)((longlong)__src + lVar13 + 1);
    *(undefined1 *)((longlong)__dest + lVar13) = *(undefined1 *)((longlong)__src + lVar13);
    *(undefined1 *)((longlong)__dest + lVar13 + 3) = uVar1;
    *(undefined1 *)((longlong)__dest + lVar13 + 2) = uVar2;
    *(undefined1 *)((longlong)__dest + lVar13 + 1) = uVar7;
    uVar1 = *(undefined1 *)((longlong)__src + (uVar8 - 1));
    uVar2 = *(undefined1 *)((longlong)__src + (uVar8 - 2));
    uVar7 = *(undefined1 *)((longlong)__src + (uVar8 - 3));
    *(undefined1 *)((longlong)__dest + lVar9) = *(undefined1 *)((longlong)__src + lVar9);
    *(undefined1 *)((longlong)__dest + (uVar8 - 1)) = uVar1;
    *(undefined1 *)((longlong)__dest + (uVar8 - 2)) = uVar2;
    *(undefined1 *)((longlong)__dest + (uVar8 - 3)) = uVar7;
    return __dest;
  }
  if (uVar8 != 0) {
    uVar1 = *(undefined1 *)((longlong)__src + (ulonglong)(__n >> 1));
    uVar2 = *(undefined1 *)((longlong)__src + (uVar8 - 1));
    *(undefined1 *)__dest = *(undefined1 *)__src;
    *(undefined1 *)((longlong)__dest + (ulonglong)(__n >> 1)) = uVar1;
    *(undefined1 *)((longlong)__dest + (uVar8 - 1)) = uVar2;
  }
  return __dest;
}

