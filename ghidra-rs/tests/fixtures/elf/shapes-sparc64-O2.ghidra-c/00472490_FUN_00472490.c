
/* WARNING: Removing unreachable block (ram,0x004725e4) */
/* WARNING: Removing unreachable block (ram,0x00472764) */
/* WARNING: Removing unreachable block (ram,0x00472794) */
/* WARNING: Removing unreachable block (ram,0x00472838) */
/* WARNING: Removing unreachable block (ram,0x00472938) */
/* WARNING: Removing unreachable block (ram,0x00472a58) */
/* WARNING: Removing unreachable block (ram,0x00472490) */
/* WARNING: Removing unreachable block (ram,0x00472950) */
/* WARNING: Removing unreachable block (ram,0x0047292c) */
/* WARNING: Removing unreachable block (ram,0x00472818) */
/* WARNING: Removing unreachable block (ram,0x00472770) */
/* WARNING: Removing unreachable block (ram,0x0047272c) */
/* WARNING: Removing unreachable block (ram,0x004725d8) */
/* WARNING: Removing unreachable block (ram,0x00472af8) */
/* WARNING: Removing unreachable block (ram,0x0047265c) */
/* WARNING: Removing unreachable block (ram,0x00472710) */

ulonglong * FUN_00472490(ulonglong param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4)

{
  bool bVar1;
  ulonglong *puVar2;
  ulonglong *puVar3;
  ulonglong *puVar4;
  ulonglong uVar5;
  ulonglong *puVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong *puVar9;
  ulonglong uVar10;
  ulonglong *puVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  undefined1 local_res77f [16];
  undefined1 local_res78f [16];
  undefined1 local_res79f [16];
  undefined1 local_res7af [16];
  undefined1 local_res7bf [16];
  undefined1 local_res7cf [16];
  undefined1 local_res7df [708];
  
  *(ulonglong *)((ulonglong)(local_res7df + 0x10) | 8) = param_2;
  puVar6 = *(ulonglong **)((ulonglong)(local_res7df + 0x10) | 8);
  *(ulonglong *)((ulonglong)local_res7df | 8) = param_4;
  puVar9 = *(ulonglong **)((ulonglong)local_res7df | 8);
  uVar7 = param_1 & 0x7fffffffffffffff;
  bVar1 = 0x8000ffffffffffff < uVar7 + 0x8001000000000000;
  if (uVar7 == 0) {
    bVar1 = puVar6 != (ulonglong *)0x0;
  }
  uVar10 = param_3 & 0x7fffffffffffffff;
  if (bVar1) {
    bVar1 = 0x8000ffffffffffff < uVar10 + 0x8001000000000000;
    if (uVar10 + 0x8001000000000000 == 0x8001000000000000) {
      bVar1 = puVar9 != (ulonglong *)0x0;
    }
    if (!bVar1) goto LAB_004725f4;
  }
  else {
LAB_004725f4:
    bVar1 = 0x7ffeffffffffffff < uVar7;
    if (uVar7 == 0x7fff000000000000) {
      bVar1 = puVar6 != (ulonglong *)0x0;
    }
    if (bVar1) {
      *(ulonglong **)((ulonglong)local_res77f | 8) = puVar6;
      return (ulonglong *)(param_1 | 0x800000000000);
    }
    bVar1 = 0x7ffeffffffffffff < uVar10;
    if (uVar10 == 0x7fff000000000000) {
      bVar1 = puVar9 != (ulonglong *)0x0;
    }
    if (bVar1) {
      *(ulonglong *)((ulonglong)local_res78f | 8) = (ulonglong)puVar9;
      return (ulonglong *)((ulonglong)local_res78f | 8);
    }
    if (puVar6 == (ulonglong *)0x0 && uVar7 == 0x7fff000000000000) {
      puVar9 = (ulonglong *)((ulonglong)puVar9 ^ (ulonglong)puVar6);
      if (puVar9 == (ulonglong *)0x0 && (param_3 ^ param_1) == 0x8000000000000000) {
        puVar9 = &_LCPI262_1;
      }
      return puVar9;
    }
    if (puVar9 == (ulonglong *)0x0 && uVar10 == 0x7fff000000000000) {
      return puVar6;
    }
    if (puVar6 == (ulonglong *)0x0 && uVar7 == 0) {
      if (puVar9 == (ulonglong *)0x0 && uVar10 == 0) {
        *(ulonglong *)((ulonglong)local_res79f | 8) = (ulonglong)puVar9 & (ulonglong)puVar6;
        return (ulonglong *)(param_3 & param_1);
      }
      return puVar6;
    }
    if (puVar9 == (ulonglong *)0x0 && uVar10 == 0) {
      return puVar6;
    }
  }
  bVar1 = uVar10 <= uVar7;
  if (uVar10 == uVar7) {
    bVar1 = puVar9 <= puVar6;
  }
  uVar10 = param_1;
  puVar4 = puVar6;
  uVar7 = param_3;
  if (!bVar1) {
    uVar10 = param_3;
    puVar4 = puVar9;
    uVar7 = param_1;
    puVar9 = puVar6;
  }
  uVar13 = uVar10 >> 0x30 & 0x7fff;
  uVar5 = uVar7 >> 0x30 & 0x7fff;
  puVar6 = (ulonglong *)(uVar10 & 0xffffffffffff);
  if ((int)uVar13 == 0) {
    if (puVar4 == (ulonglong *)0x0 && puVar6 == (ulonglong *)0x0) {
      puVar11 = (ulonglong *)0x80;
    }
    else {
      puVar11 = puVar4;
      __clzdi2();
      puVar2 = puVar6;
      __clzdi2();
      puVar11 = puVar11 + 8;
      if (puVar6 != (ulonglong *)0x0) {
        puVar11 = puVar2;
      }
    }
    uVar13 = (longlong)puVar11 - 0xfU & 0xff;
    __ashlti3(puVar6,puVar4,uVar13);
    uVar13 = 1 - uVar13;
  }
  puVar11 = (ulonglong *)(uVar7 & 0xffffffffffff);
  if ((int)uVar5 == 0) {
    if (puVar9 == (ulonglong *)0x0 && puVar11 == (ulonglong *)0x0) {
      puVar2 = (ulonglong *)0x80;
    }
    else {
      puVar2 = puVar9;
      __clzdi2();
      puVar3 = puVar11;
      __clzdi2();
      puVar2 = puVar2 + 8;
      if (puVar11 != (ulonglong *)0x0) {
        puVar2 = puVar3;
      }
    }
    uVar5 = (longlong)puVar2 - 0xfU & 0xff;
    __ashlti3(puVar11,puVar9,uVar5);
    uVar5 = 1 - uVar5;
  }
  uVar8 = (longlong)puVar9 << 3;
  uVar7 = (longlong)puVar11 << 3 | (ulonglong)puVar9 >> 0x3d | 0x8000000000000;
  if ((int)uVar13 != (int)uVar5) {
    uVar5 = uVar13 - uVar5;
    if ((uint)uVar5 < 0x80) {
      uVar12 = uVar7;
      uVar14 = uVar8;
      __ashlti3(uVar7,uVar8,-uVar5 & 0x7f);
      __lshrti3(uVar7,uVar8,uVar5 & 0xffffffff);
      uVar8 = uVar8 | (uVar14 != 0 || uVar12 != 0);
    }
    else {
      uVar7 = 0;
      uVar8 = 1;
    }
  }
  uVar5 = (longlong)puVar4 * 8;
  uVar12 = (longlong)puVar6 << 3 | (ulonglong)puVar4 >> 0x3d | 0x8000000000000;
  if ((longlong)(param_3 ^ param_1) < 0) {
    if (uVar5 == uVar8 && uVar12 == uVar7) {
      return &_LCPI262_0;
    }
    uVar7 = (uVar12 - uVar7) - (ulonglong)(uVar5 < uVar8);
    uVar5 = uVar5 - uVar8;
    if (uVar7 < 0x8000000000000) {
      uVar8 = uVar5;
      __clzdi2();
      uVar12 = uVar7;
      __clzdi2();
      uVar8 = uVar8 + 0x40;
      if (uVar7 != 0) {
        uVar8 = uVar12;
      }
      __ashlti3(uVar7,uVar5,uVar8 - 0xc & 0xffffffff);
      uVar13 = uVar13 - (uVar8 - 0xc);
      goto LAB_004729a0;
    }
  }
  else {
    uVar5 = uVar8 + uVar5;
    uVar7 = uVar7 + uVar12 + (ulonglong)(uVar5 < uVar8);
    if ((uVar7 & 0x10000000000000) != 0) {
      uVar12 = uVar7 << 0x3f;
      uVar7 = uVar7 >> 1;
      uVar5 = uVar5 >> 1 | uVar12 | uVar8 & 1;
      uVar13 = uVar13 + 1;
    }
  }
  if (0x7ffe < (int)uVar13) {
    *(ulonglong *)((ulonglong)local_res7af | 8) = 0;
    return (ulonglong *)((ulonglong)local_res7af | 8);
  }
LAB_004729a0:
  if ((int)uVar13 < 1) {
    __lshrti3();
    *(ulonglong *)((ulonglong)local_res7bf | 8) = uVar5;
    return (ulonglong *)((ulonglong)local_res7bf | 8);
  }
  uVar14 = uVar5 >> 3 | uVar7 << 0x3d;
  uVar8 = uVar14 + (4 < (uVar5 & 7));
  uVar12 = (uVar5 & 7) == 4 & uVar8;
  uVar5 = uVar12 + uVar8;
  *(ulonglong *)((ulonglong)local_res7cf | 8) = uVar5;
  return (ulonglong *)
         ((uVar13 << 0x30 | uVar7 >> 3 & 0xffffffffffff | uVar10 & 0x8000000000000000) +
          (ulonglong)(uVar8 < uVar14) + (ulonglong)(uVar5 < uVar12));
}

