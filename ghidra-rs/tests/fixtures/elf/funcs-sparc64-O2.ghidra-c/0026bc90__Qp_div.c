
/* WARNING: Removing unreachable block (ram,0x0026c994) */
/* WARNING: Removing unreachable block (ram,0x0026c9d4) */
/* WARNING: Removing unreachable block (ram,0x0026bde0) */
/* WARNING: Removing unreachable block (ram,0x0026be14) */
/* WARNING: Removing unreachable block (ram,0x0026be48) */
/* WARNING: Removing unreachable block (ram,0x0026be7c) */
/* WARNING: Removing unreachable block (ram,0x0026beb0) */
/* WARNING: Removing unreachable block (ram,0x0026c864) */
/* WARNING: Removing unreachable block (ram,0x0026bc90) */
/* WARNING: Removing unreachable block (ram,0x0026bec4) */
/* WARNING: Removing unreachable block (ram,0x0026be90) */
/* WARNING: Removing unreachable block (ram,0x0026be5c) */
/* WARNING: Removing unreachable block (ram,0x0026be28) */
/* WARNING: Removing unreachable block (ram,0x0026bdf4) */
/* WARNING: Removing unreachable block (ram,0x0026c9f8) */
/* WARNING: Removing unreachable block (ram,0x0026c9c8) */
/* WARNING: Removing unreachable block (ram,0x0026c90c) */
/* WARNING: Removing unreachable block (ram,0x0026c900) */
/* WARNING: Removing unreachable block (ram,0x0026c764) */

undefined ** _Qp_div(ulonglong *param_1,ulonglong *param_2,ulonglong *param_3)

{
  uint uVar1;
  longlong lVar2;
  longlong lVar3;
  undefined *puVar4;
  undefined *puVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  undefined **ppuVar9;
  undefined *puVar10;
  undefined *puVar11;
  undefined **ppuVar12;
  uint uVar15;
  ulonglong uVar13;
  ulonglong uVar14;
  int iVar16;
  ulonglong *puVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  ulonglong uVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  ulonglong uVar27;
  ulonglong uVar28;
  bool bVar29;
  undefined *local_res6bf;
  undefined *local_res6d7;
  undefined1 local_res6ff [16];
  undefined1 local_res70f [16];
  undefined1 local_res71f [16];
  undefined1 local_res72f [16];
  undefined1 local_res73f [16];
  undefined1 local_res74f [16];
  undefined1 local_res75f [16];
  undefined1 local_res76f [16];
  undefined1 local_res77f [16];
  undefined1 local_res78f [16];
  undefined1 local_res79f [16];
  undefined1 local_res7af [16];
  ulonglong local_res7bf [2];
  ulonglong local_res7cf [2];
  undefined1 local_res7df [708];
  
  ppuVar12 = &_GLOBAL_OFFSET_TABLE_;
  uVar28 = *param_2;
  uVar27 = param_2[1];
  uVar25 = *param_3;
  uVar26 = param_3[1];
  *(ulonglong *)((ulonglong)(local_res7df + 0x10) | 8) = uVar27;
  local_res6d7 = *(undefined **)((ulonglong)(local_res7df + 0x10) | 8);
  uVar15 = (ushort)(uVar28 >> 0x30) & 0x7fff;
  *(ulonglong *)((ulonglong)local_res7df | 8) = uVar26;
  puVar10 = *(undefined **)((ulonglong)local_res7df | 8);
  uVar1 = (ushort)(uVar25 >> 0x30) & 0x7fff;
  ppuVar9 = (undefined **)((uVar25 ^ uVar28) & 0x8000000000000000);
  local_res6bf = (undefined *)(uVar28 & 0xffffffffffff);
  puVar11 = (undefined *)(uVar25 & 0xffffffffffff);
  if ((uVar15 - 0x7fff < 0xffff8002) || (uVar1 - 0x7fff < 0xffff8002)) {
    *(ulonglong *)((ulonglong)local_res7cf | 8) = uVar27;
    uVar6 = *(ulonglong *)((ulonglong)local_res7cf | 8);
    uVar27 = uVar28 & 0x7fffffffffffffff;
    *(ulonglong *)((ulonglong)local_res7bf | 8) = uVar26;
    bVar29 = 0x7ffeffffffffffff < uVar27;
    if (uVar27 == 0x7fff000000000000) {
      bVar29 = uVar6 != 0;
    }
    if (bVar29) {
      ppuVar12 = (undefined **)((ulonglong)local_res6ff | 8);
      *ppuVar12 = local_res6d7;
      ppuVar9 = (undefined **)(uVar28 | 0x800000000000);
      goto LAB_0026c694;
    }
    uVar26 = *(ulonglong *)((ulonglong)local_res7bf | 8);
    uVar7 = uVar25 & 0x7fffffffffffffff;
    bVar29 = 0x7ffeffffffffffff < uVar7;
    if (uVar7 == 0x7fff000000000000) {
      bVar29 = uVar26 != 0;
    }
    if (bVar29) {
      ppuVar12 = (undefined **)((ulonglong)local_res70f | 8);
      *ppuVar12 = puVar10;
      ppuVar9 = (undefined **)(uVar25 | 0x800000000000);
      goto LAB_0026c694;
    }
    if (uVar6 == 0 && uVar27 == 0x7fff000000000000) {
      if (uVar26 == 0 && uVar7 == 0x7fff000000000000) {
LAB_0026c748:
        param_1[1] = 0;
        *param_1 = 0x7fff800000000000;
        return (undefined **)&_LCPI248_0;
      }
      ppuVar9 = (undefined **)((ulonglong)ppuVar9 | 0x7fff000000000000);
      ppuVar12 = (undefined **)((ulonglong)local_res71f | 8);
      *ppuVar12 = (undefined *)0x0;
      goto LAB_0026c694;
    }
    if (uVar26 == 0 && uVar7 == 0x7fff000000000000) {
      ppuVar12 = (undefined **)((ulonglong)local_res72f | 8);
      *ppuVar12 = (undefined *)0x0;
      goto LAB_0026c694;
    }
    if (uVar6 == 0 && uVar27 == 0) {
      puVar17 = (ulonglong *)((ulonglong)local_res73f | 8);
      *puVar17 = 0;
      if (uVar26 == 0 && uVar7 == 0) goto LAB_0026c748;
      goto LAB_0026c888;
    }
    if (uVar26 == 0 && uVar7 == 0) {
      ppuVar9 = (undefined **)((ulonglong)ppuVar9 | 0x7fff000000000000);
      ppuVar12 = (undefined **)((ulonglong)local_res74f | 8);
      *ppuVar12 = (undefined *)0x0;
      goto LAB_0026c694;
    }
    local_res7bf[0] = uVar25;
    local_res7cf[0] = uVar28;
    if (uVar27 < 0x1000000000000) {
      if (local_res6d7 == (undefined *)0x0 && local_res6bf == (undefined *)0x0) {
        puVar4 = (undefined *)0x80;
      }
      else {
        puVar4 = local_res6d7;
        __clzdi2();
        puVar5 = local_res6bf;
        __clzdi2();
        puVar4 = puVar4 + 0x40;
        if (local_res6bf != (undefined *)0x0) {
          puVar4 = puVar5;
        }
      }
      __ashlti3(local_res6bf,local_res6d7,(ulonglong)(puVar4 + -0xf) & 0xff);
      iVar16 = 1 - (int)((ulonglong)(puVar4 + -0xf) & 0xff);
    }
    else {
      iVar16 = 0;
    }
    if (uVar7 < 0x1000000000000) {
      if (puVar10 == (undefined *)0x0 && puVar11 == (undefined *)0x0) {
        puVar4 = (undefined *)0x80;
      }
      else {
        puVar4 = puVar10;
        __clzdi2();
        puVar5 = puVar11;
        __clzdi2();
        puVar4 = puVar4 + 0x40;
        if (puVar11 != (undefined *)0x0) {
          puVar4 = puVar5;
        }
      }
      __ashlti3(puVar11,puVar10,(ulonglong)(puVar4 + -0xf) & 0xff);
      iVar16 = (int)((ulonglong)(puVar4 + -0xf) & 0xff) + iVar16 + -1;
    }
  }
  else {
    iVar16 = 0;
  }
  uVar18 = (ulonglong)puVar11 | 0x1000000000000;
  uVar15 = iVar16 + (uVar15 - uVar1);
  uVar26 = (ulonglong)puVar10 >> 0x31 | uVar18 << 0xf;
  lVar2 = 0;
  __multi3(0,uVar26,0,0x7504f333f9de6484 - uVar26);
  uVar25 = -lVar2;
  lVar2 = 0;
  __multi3(0,uVar25,0,0x7504f333f9de6484 - uVar26);
  uVar25 = uVar25 >> 0x3f | lVar2 << 1;
  lVar2 = 0;
  __multi3(0,uVar25,0,uVar26);
  lVar3 = 0;
  __multi3(0,uVar25,0,-lVar2);
  uVar25 = uVar25 >> 0x3f | lVar3 << 1;
  lVar2 = 0;
  __multi3(0,uVar25,0,uVar26);
  lVar3 = 0;
  __multi3(0,uVar25,0,-lVar2);
  uVar25 = uVar25 >> 0x3f | lVar3 << 1;
  lVar2 = 0;
  __multi3(0,uVar25,0,uVar26);
  lVar3 = 0;
  __multi3(0,uVar25,0,-lVar2);
  uVar25 = uVar25 >> 0x3f | lVar3 << 1;
  lVar2 = 0;
  __multi3(0,uVar25,0,uVar26);
  lVar3 = 0;
  __multi3(0,uVar25,0,-lVar2);
  uVar26 = (uVar25 >> 0x3f | lVar3 << 1) - 1;
  uVar7 = ((ulonglong)puVar11 & 0x1ffffffffffff | 0x1000000000000) >> 0x11;
  uVar25 = (ulonglong)puVar10 >> 0x31 | ((ulonglong)puVar11 & 0x1ffff) << 0xf;
  uVar28 = uVar26 >> 0x20;
  uVar26 = uVar26 & 0xffffffff;
  uVar13 = uVar28 * uVar25;
  uVar8 = uVar13 + uVar26 * uVar7;
  uVar27 = ((ulonglong)puVar10 & 0x1ffffffffffff) >> 0x11;
  lVar2 = ((ulonglong)puVar10 & 0x1ffff) * 0x8000;
  uVar14 = uVar28 * lVar2;
  uVar6 = uVar14 + uVar26 * uVar27;
  uVar27 = uVar28 * uVar27;
  uVar22 = uVar27 + uVar26 * uVar25;
  uVar25 = uVar22 + (uVar6 >> 0x20 | (ulonglong)(uVar6 < uVar14) << 0x20);
  uVar14 = uVar25 + (uVar8 << 0x20);
  uVar20 = uVar14 + ((uVar6 << 0x20) + uVar26 * lVar2 < uVar6 << 0x20);
  uVar25 = -((uVar8 >> 0x20 | (ulonglong)(uVar8 < uVar13) << 0x20) + uVar28 * uVar7 +
             (ulonglong)(uVar22 < uVar27) + (ulonglong)(uVar25 < uVar22) +
             (ulonglong)(uVar14 < uVar25) + (ulonglong)(uVar20 < uVar14) + (ulonglong)(uVar20 != 0))
  ;
  uVar14 = uVar25 >> 0x20;
  uVar25 = uVar25 & 0xffffffff;
  uVar23 = uVar25 * uVar28;
  uVar6 = uVar23 + uVar14 * uVar26;
  uVar22 = -uVar20 >> 0x20;
  uVar27 = -uVar20 & 0xffffffff;
  uVar7 = uVar27 * uVar28;
  uVar8 = uVar7 + uVar22 * uVar26;
  uVar22 = uVar22 * uVar28;
  uVar13 = uVar22 + uVar25 * uVar26;
  uVar20 = uVar13 + (uVar8 >> 0x20 | (ulonglong)(uVar8 < uVar7) << 0x20);
  uVar7 = uVar20 + (uVar6 << 0x20);
  uVar26 = uVar7 + ((uVar8 << 0x20) + uVar27 * uVar26 < uVar8 << 0x20);
  uVar25 = uVar26 - 2;
  uVar23 = ((ulonglong)(uVar13 < uVar22) + (ulonglong)(uVar20 < uVar13) +
            (ulonglong)(uVar7 < uVar20) +
            (uVar6 >> 0x20 | (ulonglong)(uVar6 < uVar23) << 0x20) + uVar14 * uVar28 +
            (ulonglong)(uVar26 < uVar7) + (ulonglong)(uVar25 < uVar26)) - 1;
  uVar20 = ((ulonglong)local_res6bf & 0x3fffffffffffffff) >> 0x1e | 0x40000;
  uVar6 = uVar25 >> 0x20;
  uVar25 = uVar25 & 0xffffffff;
  uVar26 = (ulonglong)local_res6d7 >> 0x3e | ((ulonglong)local_res6bf & 0x3fffffff) << 2;
  uVar7 = ((ulonglong)local_res6d7 & 0x3fffffffffffffff) >> 0x1e;
  lVar2 = ((ulonglong)local_res6d7 & 0x3fffffff) * 4;
  uVar22 = uVar25 * uVar7 + uVar6 * lVar2;
  uVar8 = uVar25 * uVar26 + uVar6 * uVar7;
  uVar27 = uVar23 & 0xffffffff;
  uVar28 = uVar8 + uVar27 * lVar2;
  uVar13 = uVar25 * uVar20 + uVar6 * uVar26;
  uVar23 = uVar23 >> 0x20;
  uVar19 = uVar13 + lVar2 * uVar23;
  uVar21 = uVar19 + uVar27 * uVar7;
  uVar14 = uVar27 * uVar20 + uVar26 * uVar23;
  uVar22 = uVar28 + (uVar22 >> 0x20 | (ulonglong)(uVar22 < uVar25 * uVar7) << 0x20);
  uVar24 = uVar7 * uVar23 + uVar6 * uVar20;
  uVar6 = uVar24 + uVar27 * uVar26;
  uVar26 = uVar6 + (ulonglong)(uVar8 < uVar25 * uVar26) + (ulonglong)(uVar28 < uVar8);
  uVar8 = uVar26 + (uVar14 << 0x20);
  uVar25 = uVar8 + (uVar21 >> 0x20 |
                   (ulonglong)(uVar13 < uVar25 * uVar20) + (ulonglong)(uVar19 < uVar13) +
                   (ulonglong)(uVar21 < uVar19) << 0x20);
  uVar28 = uVar25 + (ulonglong)(uVar22 < uVar28) + (ulonglong)(uVar22 + (uVar21 << 0x20) < uVar22);
  uVar25 = (ulonglong)(uVar24 < uVar7 * uVar23) + (ulonglong)(uVar6 < uVar24) + uVar20 * uVar23 +
           (ulonglong)(uVar26 < uVar6) +
           ((ulonglong)(uVar14 < uVar27 * uVar20) << 0x20 | uVar14 >> 0x20) +
           (ulonglong)(uVar8 < uVar26) + (ulonglong)(uVar25 < uVar8) + (ulonglong)(uVar28 < uVar25);
  if (uVar25 < 0x2000000000000) {
    uVar6 = (ulonglong)puVar10 >> 0x20;
    uVar26 = (ulonglong)puVar10 & 0xffffffff;
    uVar8 = uVar28 >> 0x20;
    uVar27 = uVar28 & 0xffffffff;
    uVar13 = uVar8 * uVar26 + uVar27 * uVar6;
    uVar7 = (uVar13 << 0x20) + uVar27 * uVar26;
    lVar2 = (((longlong)local_res6d7 << 0x31) -
            ((ulonglong)(uVar7 < uVar13 << 0x20) +
             (uVar13 >> 0x20 | (ulonglong)(uVar13 < uVar8 * uVar26) << 0x20) +
             uVar27 * ((ulonglong)puVar11 & 0xffffffff) + uVar8 * uVar6 +
             (uVar25 & 0xffffffff) * uVar26 +
            ((longlong)puVar10 * (uVar25 >> 0x20) + uVar28 * (uVar18 >> 0x20) +
             uVar8 * (longlong)puVar11 + uVar6 * uVar25 << 0x20))) - (ulonglong)(uVar7 != 0);
    uVar26 = (ulonglong)uVar15 - 1;
  }
  else {
    uVar27 = uVar28 >> 1;
    uVar28 = uVar27 | uVar25 << 0x3f;
    uVar14 = uVar25 >> 0x21;
    uVar25 = uVar25 >> 1;
    uVar6 = (ulonglong)puVar10 >> 0x20;
    uVar26 = (ulonglong)puVar10 & 0xffffffff;
    uVar8 = uVar28 >> 0x20;
    uVar27 = uVar27 & 0xffffffff;
    uVar13 = uVar8 * uVar26 + uVar27 * uVar6;
    uVar7 = (uVar13 << 0x20) + uVar27 * uVar26;
    lVar2 = (((longlong)local_res6d7 << 0x30) -
            (((ulonglong)(uVar7 < uVar13 << 0x20) |
             uVar28 * (uVar18 >> 0x20) + (longlong)puVar10 * uVar14 + uVar6 * uVar25 +
             uVar8 * (longlong)puVar11 << 0x20) +
            (uVar13 >> 0x20 | (ulonglong)(uVar13 < uVar8 * uVar26) << 0x20) +
            (uVar25 & 0xffffffff) * uVar26 + uVar8 * uVar6 +
            uVar27 * ((ulonglong)puVar11 & 0xffffffff))) - (ulonglong)(uVar7 != 0);
    uVar26 = (ulonglong)uVar15;
  }
  uVar27 = -uVar7;
  if ((int)uVar26 < 0x4000) {
    if (-0x3fff < (int)uVar26) {
      uVar27 = lVar2 << 1 | uVar27 >> 0x3f;
      bVar29 = uVar27 < uVar18;
      if (uVar27 == uVar18) {
        bVar29 = (undefined *)(uVar7 * -2) < puVar10;
      }
      *(ulonglong *)((ulonglong)local_res7af | 8) = uVar28 + !bVar29;
      ppuVar9 = (undefined **)
                ((uVar25 & 0xffffffffffff | (ulonglong)ppuVar9) +
                 (ulonglong)(uVar28 + !bVar29 < uVar28) + (uVar26 + 0x3fff << 0x30));
      param_1[1] = *(ulonglong *)((ulonglong)local_res7af | 8);
      *param_1 = (ulonglong)ppuVar9;
      return ppuVar9;
    }
    if ((int)(uVar26 + 0x3fff) == 0) {
      uVar26 = lVar2 << 1 | uVar27 >> 0x3f;
      bVar29 = uVar26 <= uVar18;
      if (uVar26 == uVar18) {
        bVar29 = (undefined *)(uVar7 * -2) <= puVar10;
      }
      uVar25 = (uVar25 & 0xffffffffffff) + (ulonglong)(uVar28 + !bVar29 < uVar28);
      if (uVar25 < 0x1000000000000) {
        *(ulonglong *)((ulonglong)local_res76f | 8) = uVar28 + !bVar29;
        ppuVar9 = (undefined **)(uVar25 | (ulonglong)ppuVar9);
        param_1[1] = *(ulonglong *)((ulonglong)local_res76f | 8);
        *param_1 = (ulonglong)ppuVar9;
        return ppuVar9;
      }
      ppuVar9 = (undefined **)((ulonglong)ppuVar9 | 0x1000000000000);
      ppuVar12 = (undefined **)((ulonglong)local_res77f | 8);
      *ppuVar12 = (undefined *)0x0;
    }
    else {
      uVar26 = 2 - uVar26 & 0x7f;
      if ((uint)uVar26 < 0x71) {
        uVar27 = lVar2 << 1 | uVar27 >> 0x3f;
        bVar29 = uVar27 <= uVar18;
        if (uVar27 == uVar18) {
          bVar29 = (undefined *)(uVar7 * -2) <= puVar10;
        }
        uVar27 = uVar28 + !bVar29;
        uVar25 = uVar25 + (uVar27 < uVar28);
        __lshrti3(uVar25,uVar27,uVar26);
        puVar17 = (ulonglong *)((ulonglong)local_res79f | 8);
        *puVar17 = uVar27;
        ppuVar12 = (undefined **)(uVar25 & 0xffffffffffff | (ulonglong)ppuVar9);
        ppuVar9 = ppuVar12;
LAB_0026c888:
        param_1[1] = *puVar17;
        *param_1 = (ulonglong)ppuVar9;
        return ppuVar12;
      }
      ppuVar12 = (undefined **)((ulonglong)local_res78f | 8);
      *ppuVar12 = (undefined *)0x0;
    }
  }
  else {
    ppuVar9 = (undefined **)((ulonglong)ppuVar9 | 0x7fff000000000000);
    ppuVar12 = (undefined **)((ulonglong)local_res75f | 8);
    *ppuVar12 = (undefined *)0x0;
  }
LAB_0026c694:
  param_1[1] = (ulonglong)*ppuVar12;
  *param_1 = (ulonglong)ppuVar9;
  return ppuVar12;
}

