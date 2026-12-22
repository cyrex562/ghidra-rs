
/* WARNING: Removing unreachable block (ram,0x004700f4) */
/* WARNING: Removing unreachable block (ram,0x004701b8) */
/* WARNING: Removing unreachable block (ram,0x004701f4) */
/* WARNING: Removing unreachable block (ram,0x0046f998) */
/* WARNING: Removing unreachable block (ram,0x0046f9cc) */
/* WARNING: Removing unreachable block (ram,0x0046fa00) */
/* WARNING: Removing unreachable block (ram,0x0046fa34) */
/* WARNING: Removing unreachable block (ram,0x0046fa6c) */
/* WARNING: Removing unreachable block (ram,0x0046f8b4) */
/* WARNING: Removing unreachable block (ram,0x0046fa58) */
/* WARNING: Removing unreachable block (ram,0x0046fa20) */
/* WARNING: Removing unreachable block (ram,0x0046f9ec) */
/* WARNING: Removing unreachable block (ram,0x0046f9b8) */
/* WARNING: Removing unreachable block (ram,0x0046f984) */
/* WARNING: Removing unreachable block (ram,0x004701c8) */
/* WARNING: Removing unreachable block (ram,0x00470168) */
/* WARNING: Removing unreachable block (ram,0x004700e4) */
/* WARNING: Removing unreachable block (ram,0x0047002c) */
/* WARNING: Removing unreachable block (ram,0x00470000) */
/* WARNING: Removing unreachable block (ram,0x0046ff28) */
/* WARNING: Removing unreachable block (ram,0x00470130) */
/* WARNING: Removing unreachable block (ram,0x00470144) */
/* WARNING: Removing unreachable block (ram,0x0046fe2c) */

ulonglong __divxf3(ulonglong *param_1,ulonglong param_2,uint param_3)

{
  ushort uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  longlong lVar6;
  longlong lVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  uint uVar12;
  ulonglong uVar10;
  ulonglong uVar11;
  int iVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  ushort uVar20;
  uint uVar21;
  bool bVar22;
  ulonglong local_res7b7;
  ulonglong local_res7c7;
  undefined4 local_res7f3;
  ulonglong in_stack_000008c7;
  undefined1 uStack00000000000008d3;
  
  uVar1 = *(ushort *)((ulonglong)&uStack00000000000008d3 | 2);
  uVar12 = uVar1 & 0x7fff;
  uVar20 = uVar1 ^ (ushort)param_3;
  if ((0x8001 < ((param_3 & 0x7fff) - 0x7fff & 0xffff)) && (0x8001 < (uVar12 - 0x7fff & 0xffff))) {
    local_res7f3 = 0xffff0000;
    uVar18 = 0;
    local_res7b7 = 0;
    iVar13 = 0;
    local_res7c7 = param_2;
LAB_0046f950:
    uVar12 = iVar13 + ((param_3 & 0x7fff) - uVar12);
    uVar16 = uVar18;
    __multi3(uVar18,in_stack_000008c7,0,0x7504f333f9de6484 - in_stack_000008c7);
    uVar16 = -uVar16;
    lVar6 = 0;
    __multi3(0,uVar16,0,0x7504f333f9de6484 - in_stack_000008c7);
    uVar16 = uVar16 >> 0x3f | lVar6 << 1;
    lVar6 = 0;
    __multi3(0,uVar16,uVar18,in_stack_000008c7);
    lVar7 = 0;
    __multi3(0,uVar16,0,-lVar6);
    uVar16 = uVar16 >> 0x3f | lVar7 << 1;
    lVar6 = 0;
    __multi3(0,uVar16,uVar18,in_stack_000008c7);
    lVar7 = 0;
    __multi3(0,uVar16,0,-lVar6);
    uVar16 = uVar16 >> 0x3f | lVar7 << 1;
    lVar6 = 0;
    __multi3(0,uVar16,uVar18,in_stack_000008c7);
    lVar7 = 0;
    __multi3(0,uVar16,0,-lVar6);
    uVar16 = uVar16 >> 0x3f | lVar7 << 1;
    lVar6 = 0;
    __multi3(0,uVar16,uVar18,in_stack_000008c7);
    lVar7 = 0;
    __multi3(0,uVar16,0,-lVar6);
    uVar16 = (uVar16 >> 0x3f | lVar7 << 1) - 1;
    uVar8 = uVar16 >> 0x20;
    uVar16 = uVar16 & 0xffffffff;
    uVar10 = uVar8 * (in_stack_000008c7 & 0xffffffff);
    uVar2 = uVar10 + uVar16 * (in_stack_000008c7 >> 0x20);
    uVar14 = (uVar2 << 0x20) + uVar16 * (in_stack_000008c7 & 0xffffffff);
    uVar2 = -((uVar2 >> 0x20 | (ulonglong)(uVar2 < uVar10) << 0x20) +
              uVar8 * (in_stack_000008c7 >> 0x20) + (ulonglong)(uVar14 < uVar2 << 0x20) +
             (ulonglong)(uVar14 != 0));
    uVar19 = uVar2 >> 0x20;
    uVar2 = uVar2 & 0xffffffff;
    uVar3 = uVar2 * uVar8;
    uVar5 = uVar3 + uVar19 * uVar16;
    uVar4 = -uVar14 >> 0x20;
    uVar10 = -uVar14 & 0xffffffff;
    uVar14 = uVar10 * uVar8;
    uVar9 = uVar14 + uVar4 * uVar16;
    uVar4 = uVar4 * uVar8;
    uVar11 = uVar4 + uVar2 * uVar16;
    uVar17 = uVar11 + (uVar9 >> 0x20 | (ulonglong)(uVar9 < uVar14) << 0x20);
    uVar14 = uVar17 + (uVar5 << 0x20);
    uVar16 = uVar14 + ((uVar9 << 0x20) + uVar10 * uVar16 < uVar9 << 0x20);
    uVar2 = uVar16 - 2;
    uVar17 = ((ulonglong)(uVar11 < uVar4) + (ulonglong)(uVar17 < uVar11) +
              (ulonglong)(uVar14 < uVar17) +
              (uVar5 >> 0x20 | (ulonglong)(uVar5 < uVar3) << 0x20) + uVar19 * uVar8 +
              (ulonglong)(uVar16 < uVar14) + (ulonglong)(uVar2 < uVar16)) - 1;
    uVar19 = (local_res7b7 & 0x3fff) << 2 | local_res7c7 >> 0x3e;
    uVar16 = uVar17 & 0xffffffff;
    uVar5 = uVar2 >> 0x20;
    uVar8 = (uVar2 & 0xffffffff) * uVar19;
    uVar11 = (local_res7c7 & 0x3fffffffffffffff) >> 0x1e;
    uVar2 = (uVar2 & 0xffffffff) * uVar11;
    lVar6 = (local_res7c7 & 0x3fffffff) * 4;
    uVar14 = uVar2 + uVar5 * lVar6;
    uVar10 = uVar8 + uVar5 * uVar11;
    uVar9 = uVar10 + uVar16 * lVar6;
    uVar17 = uVar17 >> 0x20;
    uVar4 = uVar5 * uVar19 + lVar6 * uVar17;
    uVar3 = uVar4 + uVar16 * uVar11;
    uVar14 = uVar9 + (uVar14 >> 0x20 | (ulonglong)(uVar14 < uVar2) << 0x20);
    uVar11 = uVar16 * uVar19 + uVar11 * uVar17;
    uVar15 = uVar11 + (uVar17 * uVar19 << 0x20);
    uVar2 = uVar15 + (ulonglong)(uVar10 < uVar8) + (ulonglong)(uVar9 < uVar10);
    uVar4 = uVar2 + (uVar3 >> 0x20 |
                    (ulonglong)(uVar4 < uVar5 * uVar19) + (ulonglong)(uVar3 < uVar4) << 0x20);
    uVar10 = uVar4 + (ulonglong)(uVar14 < uVar9) + (ulonglong)(uVar14 + (uVar3 << 0x20) < uVar14);
    lVar6 = (ulonglong)(uVar11 < uVar16 * uVar19) + (uVar17 * uVar19 >> 0x20) +
            (ulonglong)(uVar15 < uVar11) + (ulonglong)(uVar2 < uVar15) + (ulonglong)(uVar4 < uVar2)
            + (ulonglong)(uVar10 < uVar4);
    if (lVar6 == 0) {
      uVar16 = (ulonglong)uVar12 - 1;
    }
    else {
      uVar10 = uVar10 >> 1 | lVar6 << 0x3f;
      uVar16 = (ulonglong)uVar12;
    }
    if ((int)uVar16 < 0x4000) {
      uVar1 = (ushort)local_res7f3;
      if (-0x3fff < (int)uVar16) {
        uVar2 = 0;
        if ((uVar18 & 0xfffe) == 0) {
          uVar2 = (ulonglong)
                  ((in_stack_000008c7 >> 1 | uVar18 << 0x3f) < -(uVar10 * in_stack_000008c7));
        }
        uVar18 = uVar16 + 0x3fff + (ulonglong)(uVar10 + uVar2 < uVar10) |
                 (longlong)(short)uVar20 & 0xffffffffffff8000U;
        *(ushort *)(param_1 + 1) = (ushort)uVar18 & ~uVar1;
        *param_1 = uVar10 + uVar2 | 0x8000000000000000;
        return uVar18;
      }
      uVar20 = (ushort)((longlong)(short)uVar20 & 0xffffffffffff8000U);
      if ((((int)(uVar16 + 0x3fff) != 0) ||
          ((uVar18 & 0xfffe) != 0 ||
           -(uVar10 * in_stack_000008c7) <= (in_stack_000008c7 >> 1 | uVar18 << 0x3f))) ||
         (uVar10 != 0x7fffffffffffffff)) {
        *(ushort *)(param_1 + 1) = uVar20 & ~uVar1;
        *param_1 = 0;
        return uVar10;
      }
      uVar20 = (uVar20 | 1) & ~uVar1;
    }
    else {
      uVar20 = uVar20 | 0x7fff;
    }
    *(ushort *)(param_1 + 1) = uVar20;
    *param_1 = 0x8000000000000000;
    return 0;
  }
  uVar21 = param_3 & 0x7fff;
  bVar22 = 0x7ffe < uVar21;
  if (uVar21 == 0x7fff) {
    bVar22 = 0x8000000000000000 < param_2;
  }
  if (bVar22) {
    *(ushort *)(param_1 + 1) = (ushort)param_3;
    *param_1 = param_2 | 0x4000000000000000;
    return 0x4000000000000000;
  }
  bVar22 = 0x7ffe < uVar12;
  if (uVar12 == 0x7fff) {
    bVar22 = 0x8000000000000000 < in_stack_000008c7;
  }
  if (bVar22) {
    *(ushort *)(param_1 + 1) = uVar1;
    *param_1 = in_stack_000008c7 | 0x4000000000000000;
    return 0x4000000000000000;
  }
  if (param_2 == 0x8000000000000000 && uVar21 == 0x7fff) {
    uVar18 = 0x8000000000000000;
    uVar20 = uVar20 | 0x7fff;
    if (in_stack_000008c7 == 0x8000000000000000 && uVar12 == 0x7fff) {
      uVar18 = 0xc000000000000000;
      uVar20 = 0x7fff;
    }
    *(ushort *)(param_1 + 1) = uVar20;
    *param_1 = uVar18;
    return 0x7fff;
  }
  if (in_stack_000008c7 != 0x8000000000000000 || uVar12 != 0x7fff) {
    if (param_2 != 0 || uVar21 != 0) {
      if (in_stack_000008c7 == 0 && (uVar1 & 0x7fff) == 0) {
        *(ushort *)(param_1 + 1) = uVar20 | 0x7fff;
        *param_1 = 0x8000000000000000;
        return 0;
      }
      if (uVar21 == 0 && param_2 < 0x8000000000000000) {
        if (param_2 == 0) {
          uVar18 = 0x50;
        }
        else {
          lVar6 = 0;
          __clzdi2();
          uVar16 = param_2 >> 0x10;
          __clzdi2();
          uVar18 = lVar6 + 0x40;
          if (param_2 >> 0x10 != 0) {
            uVar18 = uVar16;
          }
        }
        uVar18 = uVar18 + 0x70 & 0x7f;
        local_res7b7 = 0;
        __ashlti3(0,param_2,uVar18);
        iVar13 = 1 - (int)uVar18;
      }
      else {
        local_res7b7 = 0;
        iVar13 = 0;
      }
      local_res7f3 = 0xffff0000;
      local_res7c7 = param_2;
      if ((uVar1 & 0x7fff) == 0 && in_stack_000008c7 < 0x8000000000000000) {
        if (in_stack_000008c7 == 0) {
          uVar18 = 0x50;
        }
        else {
          lVar6 = 0;
          __clzdi2();
          uVar16 = in_stack_000008c7 >> 0x10;
          __clzdi2();
          uVar18 = lVar6 + 0x40;
          if (in_stack_000008c7 >> 0x10 != 0) {
            uVar18 = uVar16;
          }
        }
        uVar16 = uVar18 + 0x70 & 0x7f;
        uVar18 = 0;
        __ashlti3(0,in_stack_000008c7,uVar16);
        uVar18 = uVar18 & 0xffff;
        iVar13 = (int)uVar16 + iVar13 + -1;
      }
      else {
        uVar18 = 0;
      }
      goto LAB_0046f950;
    }
    if (in_stack_000008c7 == 0 && (uVar1 & 0x7fff) == 0) {
      *(undefined2 *)(param_1 + 1) = 0x7fff;
      *param_1 = 0xc000000000000000;
      return 0x7fff;
    }
  }
  *(ushort *)(param_1 + 1) = uVar20 & 0x8000;
  *param_1 = 0;
  return 0x7fff;
}

