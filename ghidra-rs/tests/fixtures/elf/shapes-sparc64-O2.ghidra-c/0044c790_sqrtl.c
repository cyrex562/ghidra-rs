
/* WARNING: Removing unreachable block (ram,0x0044c8cc) */
/* WARNING: Removing unreachable block (ram,0x0044c908) */
/* WARNING: Removing unreachable block (ram,0x0044c934) */
/* WARNING: Removing unreachable block (ram,0x0044c960) */
/* WARNING: Removing unreachable block (ram,0x0044c9a8) */
/* WARNING: Removing unreachable block (ram,0x0044ca08) */
/* WARNING: Removing unreachable block (ram,0x0044ca3c) */
/* WARNING: Removing unreachable block (ram,0x0044cbd4) */
/* WARNING: Removing unreachable block (ram,0x0044c790) */
/* WARNING: Removing unreachable block (ram,0x0044cab0) */
/* WARNING: Removing unreachable block (ram,0x0044ca24) */
/* WARNING: Removing unreachable block (ram,0x0044c9c4) */
/* WARNING: Removing unreachable block (ram,0x0044c97c) */
/* WARNING: Removing unreachable block (ram,0x0044c948) */
/* WARNING: Removing unreachable block (ram,0x0044c920) */
/* WARNING: Removing unreachable block (ram,0x0044c8e4) */
/* WARNING: Removing unreachable block (ram,0x0044ccd8) */
/* WARNING: Removing unreachable block (ram,0x0044cc1c) */
/* WARNING: Removing unreachable block (ram,0x0044c794) */

undefined8 *
sqrtl(ulonglong param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4,undefined8 param_5,
     undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  undefined8 uVar1;
  longlong lVar2;
  longlong lVar3;
  undefined1 *puVar4;
  ulonglong uVar5;
  longlong lVar6;
  undefined8 *puVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  longlong lVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  bool bVar14;
  ulonglong local_res73f;
  undefined8 local_res747;
  ulonglong local_res74f;
  ulonglong local_res757;
  undefined1 local_res75f [16];
  ulonglong local_res76f [2];
  ulonglong local_res77f [2];
  undefined8 local_res78f;
  undefined8 local_res797;
  ulonglong local_res79f;
  ulonglong local_res7a7;
  ulonglong local_res7af;
  ulonglong local_res7b7;
  ulonglong local_res7bf [2];
  undefined8 local_res7cf;
  undefined8 local_res7d7;
  undefined1 local_res7df [708];
  
  uVar5 = param_1 >> 0x30;
  uVar13 = uVar5 - 0x7fff;
  *(ulonglong *)((ulonglong)(local_res7df + 0x10) | 8) = param_2;
  uVar12 = *(ulonglong *)((ulonglong)(local_res7df + 0x10) | 8);
  bVar14 = uVar5 <= uVar13;
  if (uVar5 <= uVar13) {
    bVar14 = 0xffffffffffff8001 < uVar13;
  }
  if (!bVar14) {
    local_res7cf = 0;
    local_res7d7 = 0;
    puVar4 = local_res7df;
    _Qp_feq(puVar4,&local_res7cf,param_5,param_6,param_7,param_8);
    if ((int)puVar4 != 0) {
      return &_LCPI126_0;
    }
    if (uVar12 == 0 && param_1 == 0x7fff000000000000) {
      return (undefined8 *)0x7fff000000000000;
    }
    bVar14 = param_1 < 0x7fff000000000001;
    if (param_1 == 0x7fff000000000000) {
      bVar14 = uVar12 == 0;
    }
    if (!bVar14) {
      return &_LCPI126_1;
    }
    local_res78f = 0x406f000000000000;
    local_res797 = 0;
    local_res79f = param_1;
    local_res7a7 = param_2;
    _Qp_mul(&local_res7af,&local_res79f,&local_res78f);
    local_res7bf[0] = local_res7af;
    *(ulonglong *)((ulonglong)local_res7bf | 8) = local_res7b7;
    uVar12 = *(ulonglong *)((ulonglong)local_res7bf | 8);
    uVar5 = (local_res7af >> 0x30) - 0x70;
    param_1 = local_res7af;
  }
  lVar6 = uVar12 << 0xe;
  uVar13 = (param_1 & 0x1ffffffffffff) << 0xe | uVar12 >> 0x32;
  if ((uVar5 & 1) == 0) {
    lVar6 = uVar12 << 0xf;
    uVar13 = param_1 << 0xf | uVar12 >> 0x31 | 0x8000000000000000;
  }
  lVar10 = (ulonglong)*(ushort *)(_L__anon_973084937 + (param_1 >> 0x29 & 0xfe)) * 0x10000;
  uVar12 = (ulonglong)*(ushort *)(_L__anon_973084937 + (param_1 >> 0x29 & 0xfe)) *
           (0xc0000000 - ((lVar10 * (uVar13 >> 0x20) >> 0x20) * lVar10 >> 0x20) & 0xffffffff) *
           0x20000 & 0xfffffffe00000000;
  uVar1 = 0;
  __multi3(0,uVar13,0,uVar12);
  lVar10 = 0;
  __multi3(0,uVar1,0,uVar12);
  lVar2 = 0;
  __multi3(0,-0x4000000000000000 - lVar10,0,uVar12);
  lVar3 = 0;
  __multi3(0,uVar1,0,-0x4000000000000000 - lVar10);
  lVar10 = 0;
  __multi3(0,lVar3 << 1,0,lVar2 << 1);
  lVar3 = 0;
  __multi3(0,lVar2 << 1,0,-0x4000000000000000 - lVar10);
  lVar3 = lVar3 << 1;
  lVar2 = 0;
  lVar10 = lVar3;
  __multi3(0,lVar3,0,uVar13);
  uVar12 = 0;
  __multi3(0,lVar3,0,lVar6);
  uVar9 = uVar12 + lVar10;
  uVar8 = lVar2 + (ulonglong)(uVar9 < uVar12);
  lVar10 = 0;
  uVar12 = uVar8;
  __multi3(0,uVar8,0,lVar3);
  lVar2 = 0;
  __multi3(0,uVar9,0,lVar3);
  uVar13 = uVar12 + lVar2;
  uVar11 = 0xc000000000000000 - (lVar10 + (ulonglong)(uVar13 < uVar12) + (ulonglong)(uVar13 != 0));
  lVar10 = 0;
  uVar12 = uVar11;
  __multi3(0,uVar11,0,uVar8);
  lVar2 = 0;
  __multi3(0,uVar11,0,uVar9);
  lVar3 = 0;
  __multi3(0,-uVar13,0,uVar8);
  uVar13 = uVar12 + lVar2;
  uVar9 = uVar13 + lVar3;
  uVar8 = (lVar10 + (ulonglong)(uVar13 < uVar12) + (ulonglong)(uVar9 < uVar13) +
          (ulonglong)(uVar9 - 4 < uVar9)) - 1;
  uVar9 = uVar9 - 4 >> 0xd | uVar8 << 0x33;
  uVar8 = uVar8 >> 0xd;
  uVar12 = uVar8;
  uVar13 = uVar9;
  __multi3(uVar8,uVar9,uVar8,uVar9);
  puVar7 = (undefined8 *)((uVar12 - (lVar6 << 0x22)) + uVar8 + (ulonglong)(uVar13 + uVar9 < uVar13))
  ;
  uVar12 = uVar9 + uVar13 + uVar9;
  uVar13 = -((longlong)puVar7 >> 0x3f) + uVar9;
  *(ulonglong *)((ulonglong)local_res77f | 8) = uVar13;
  local_res74f = uVar8 + (uVar13 < (ulonglong)-((longlong)puVar7 >> 0x3f)) & 0xffffffffffff |
                 (uVar5 << 0x2f) + 0x1fff800000000000 & 0xffff000000000000;
  uVar5 = (longlong)puVar7 + (ulonglong)(uVar12 == 0xffffffffffffffff) + (uVar12 < uVar9) + uVar8;
  local_res757 = *(ulonglong *)((ulonglong)local_res77f | 8);
  if (uVar12 == 0xffffffffffffffff && uVar5 == 0) {
    return puVar7;
  }
  local_res73f = (uVar5 ^ (ulonglong)puVar7) & 0x8000000000000000 | 0x1000000000000;
  puVar7 = (undefined8 *)((ulonglong)local_res76f | 8);
  *puVar7 = 0;
  local_res747 = *puVar7;
  local_res76f[0] = local_res73f;
  local_res77f[0] = local_res74f;
  _Qp_add(local_res75f,&local_res74f,&local_res73f);
  return puVar7;
}

