
/* WARNING: Removing unreachable block (ram,0x0044d3f0) */
/* WARNING: Removing unreachable block (ram,0x0044ce74) */
/* WARNING: Removing unreachable block (ram,0x0044ceb0) */
/* WARNING: Removing unreachable block (ram,0x0044ced8) */
/* WARNING: Removing unreachable block (ram,0x0044cf4c) */
/* WARNING: Removing unreachable block (ram,0x0044cfd0) */
/* WARNING: Removing unreachable block (ram,0x0044d010) */
/* WARNING: Removing unreachable block (ram,0x0044d0a8) */
/* WARNING: Removing unreachable block (ram,0x0044d15c) */
/* WARNING: Removing unreachable block (ram,0x0044d290) */
/* WARNING: Removing unreachable block (ram,0x0044cd5c) */
/* WARNING: Removing unreachable block (ram,0x0044d178) */
/* WARNING: Removing unreachable block (ram,0x0044d0cc) */
/* WARNING: Removing unreachable block (ram,0x0044d08c) */
/* WARNING: Removing unreachable block (ram,0x0044cfec) */
/* WARNING: Removing unreachable block (ram,0x0044cf70) */
/* WARNING: Removing unreachable block (ram,0x0044cf30) */
/* WARNING: Removing unreachable block (ram,0x0044cec4) */
/* WARNING: Removing unreachable block (ram,0x0044ce98) */
/* WARNING: Removing unreachable block (ram,0x0044ce5c) */
/* WARNING: Removing unreachable block (ram,0x0044d3ac) */
/* WARNING: Removing unreachable block (ram,0x0044d370) */

ulonglong * __sqrtx(ulonglong local_res7ef,ulonglong *param_2,ulonglong param_3,ulonglong param_4)

{
  ulonglong uVar1;
  undefined8 uVar2;
  longlong lVar3;
  longlong lVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  longlong lVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  bool bVar16;
  ulonglong *puVar17;
  ulonglong *puVar18;
  ulonglong *puVar19;
  ulonglong *puVar20;
  ulonglong *puVar21;
  ulonglong *puVar22;
  ulonglong local_res7bf;
  undefined2 local_res7c7;
  undefined8 local_res7cf;
  undefined2 local_res7d7;
  undefined1 local_res7d9;
  undefined1 local_res7da;
  undefined1 local_res7db;
  undefined1 local_res7dc;
  undefined1 local_res7dd;
  undefined1 local_res7de;
  ulonglong local_res7df;
  ushort local_res7e7;
  ushort local_res7f7;
  
  if (((int)param_4 - 0x7fffU & 0xffff) < 0x8002) {
    uVar10 = param_4 & 0xffff;
    if (((param_3 == 0 && uVar10 == 0x8000) || (param_3 == 0 && uVar10 == 0)) ||
       (param_3 == 0x8000000000000000 && uVar10 == 0x7fff)) goto LAB_0044d2a4;
    bVar16 = 0x7ffe < uVar10;
    if (uVar10 == 0x7fff) {
      bVar16 = 0x8000000000000000 < param_3;
    }
    if (bVar16) {
      puVar17 = param_2;
      puVar18 = param_2;
      puVar19 = param_2;
      puVar20 = param_2;
      puVar21 = param_2;
      puVar22 = param_2;
      __subxf3(&local_res7cf,param_3,param_4);
      __divxf3(&local_res7bf,local_res7cf,local_res7d7,local_res7d9,local_res7da,local_res7db,
               local_res7dc,local_res7dd,local_res7de,0,0,puVar17,puVar18,puVar19,puVar20,puVar21,
               puVar22);
      *(undefined2 *)(param_2 + 1) = local_res7c7;
      *param_2 = local_res7bf;
      return param_2;
    }
    __mulxf3(&local_res7ef,param_3,param_4);
    param_4 = (ulonglong)local_res7f7 - 0x3f;
    param_3 = local_res7ef;
  }
  else {
    param_4 = param_4 & 0xffff;
  }
  uVar10 = param_3 >> 0x39 | 0x40;
  if ((param_4 & 1) == 0) {
    uVar10 = param_3 >> 0x39 & 0x3f;
  }
  uVar1 = param_3 >> 0x31;
  uVar14 = param_3 << 0xf;
  if ((param_4 & 1) == 0) {
    uVar1 = param_3 >> 0x30;
    uVar14 = param_3 << 0x10;
  }
  lVar9 = (ulonglong)*(ushort *)(_L__anon_973084937 + uVar10 * 2) * 0x10000;
  uVar10 = (ulonglong)*(ushort *)(_L__anon_973084937 + uVar10 * 2) *
           (0xc0000000 - ((lVar9 * (uVar14 >> 0x30 | uVar1 << 0x10) >> 0x20) * lVar9 >> 0x20) &
           0xffffffff) * 0x20000 & 0xfffffffe00000000;
  uVar8 = uVar14 >> 0x10 | uVar1 << 0x30;
  uVar2 = 0;
  __multi3(0,uVar10,0,uVar8);
  lVar9 = 0;
  __multi3(0,uVar2,0,uVar10);
  lVar3 = 0;
  __multi3(0,-0x4000000000000000 - lVar9,0,uVar10);
  lVar4 = 0;
  __multi3(0,uVar2,0,-0x4000000000000000 - lVar9);
  lVar9 = 0;
  __multi3(0,lVar4 << 1,0,lVar3 << 1);
  uVar10 = 0;
  __multi3(0,lVar3 << 1,0,-0x4000000000000000 - lVar9);
  uVar11 = uVar14 >> 0x28 | uVar1 << 0x18;
  uVar13 = uVar10 >> 0x17 & 0xffffffffff;
  uVar15 = (uVar10 & 0x7fffff) << 0x11;
  lVar9 = 0;
  uVar10 = uVar13;
  __multi3(0,uVar13,0,uVar11);
  uVar5 = 0;
  uVar1 = uVar15;
  __multi3(0,uVar15,0,uVar11);
  uVar6 = 0;
  uVar11 = uVar13;
  __multi3(0,uVar13,0,uVar14 & 0xffffff8000);
  uVar11 = uVar11 >> 0x28 | (uVar6 & 0xffff) << 0x18;
  uVar10 = uVar11 + uVar10;
  uVar7 = uVar10 + (uVar1 >> 0x28 | (uVar5 & 0xffff) << 0x18);
  uVar12 = uVar7 >> 0x28 |
           (lVar9 + (ulonglong)(uVar10 < uVar11) + (ulonglong)(uVar7 < uVar10) & 0xffff) << 0x18;
  uVar7 = uVar7 & 0xffffffffff;
  lVar9 = 0;
  uVar10 = uVar12;
  __multi3(0,uVar12,0,uVar13);
  uVar5 = 0;
  uVar1 = uVar12;
  __multi3(0,uVar12,0,uVar15);
  uVar6 = 0;
  uVar11 = uVar7;
  __multi3(0,uVar7,0,uVar13);
  uVar5 = uVar10 + (uVar1 >> 0x28 | (uVar5 & 0xffff) << 0x18);
  uVar1 = uVar5 + (uVar11 >> 0x28 | (uVar6 & 0xffff) << 0x18);
  uVar5 = -uVar1 >> 0x28 |
          (-(lVar9 + (ulonglong)(uVar5 < uVar10) + (ulonglong)(uVar1 < uVar5) +
            (ulonglong)(uVar1 != 0)) - 0x4000 & 0xffff) << 0x18;
  uVar6 = -uVar1 & 0xffffffffff;
  lVar9 = 0;
  uVar10 = uVar5;
  __multi3(0,uVar5,0,uVar12);
  uVar1 = 0;
  __multi3(0,uVar5,0,uVar7);
  uVar11 = 0;
  __multi3(0,uVar6,0,uVar12);
  uVar1 = uVar10 + (uVar5 >> 0x28 | (uVar1 & 0xffff) << 0x18);
  uVar11 = uVar1 + (uVar6 >> 0x28 | (uVar11 & 0xffff) << 0x18);
  uVar5 = uVar11 - 4;
  uVar10 = (lVar9 + (ulonglong)(uVar1 < uVar10) + (ulonglong)(uVar11 < uVar1) +
           (ulonglong)(uVar5 < uVar11)) - 1;
  uVar11 = uVar10 & 0xffff;
  uVar7 = uVar11 >> 0xe;
  uVar6 = uVar5 >> 0xe | uVar10 << 0x32;
  uVar10 = uVar5 >> 0xe & 0xffffffffff;
  lVar9 = 0;
  __multi3(0,uVar10,0,uVar10);
  uVar1 = uVar6;
  __multi3(uVar7,uVar6,0,uVar5 >> 0x36 | uVar11 << 10);
  uVar5 = uVar6 - (uVar14 << 0x30);
  uVar11 = uVar5 + (uVar1 << 0x29);
  uVar14 = ((uVar7 - uVar8) - (ulonglong)(uVar6 < uVar14 << 0x30)) + (uVar1 >> 0x17) +
           (ulonglong)(uVar11 < uVar5) + lVar9 + (ulonglong)(uVar11 + uVar10 < uVar11);
  uVar10 = uVar6 + uVar11 + uVar10;
  param_3 = ((uVar14 & 0x8000) >> 0xf) + uVar6 | 0x8000000000000000;
  param_4 = (param_4 >> 1) + (ulonglong)((param_4 << 0x3f) + 0x8000000000000000 < param_4 << 0x3f) +
            0x1fff & 0xffffffff0000ffff;
  if (uVar10 != 0xffffffffffffffff ||
      (uVar7 + uVar14 + (ulonglong)(uVar10 < uVar6) + (ulonglong)(uVar10 == 0xffffffffffffffff) &
      0xffff) != 0) {
    __addxf3(&local_res7df,param_3,param_4);
    param_4 = (ulonglong)local_res7e7;
    param_3 = local_res7df;
  }
LAB_0044d2a4:
  *(short *)(param_2 + 1) = (short)param_4;
  *param_2 = param_3;
  return param_2;
}

