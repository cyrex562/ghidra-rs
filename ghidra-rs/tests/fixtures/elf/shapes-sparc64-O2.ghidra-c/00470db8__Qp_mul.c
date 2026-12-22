
/* WARNING: Removing unreachable block (ram,0x004714a8) */
/* WARNING: Removing unreachable block (ram,0x00471540) */
/* WARNING: Removing unreachable block (ram,0x00471578) */
/* WARNING: Removing unreachable block (ram,0x0047137c) */
/* WARNING: Removing unreachable block (ram,0x004713ac) */
/* WARNING: Removing unreachable block (ram,0x00470db8) */
/* WARNING: Removing unreachable block (ram,0x00471394) */
/* WARNING: Removing unreachable block (ram,0x00471360) */
/* WARNING: Removing unreachable block (ram,0x0047154c) */
/* WARNING: Removing unreachable block (ram,0x004714f0) */
/* WARNING: Removing unreachable block (ram,0x0047149c) */
/* WARNING: Removing unreachable block (ram,0x00471344) */
/* WARNING: Removing unreachable block (ram,0x004712a0) */
/* WARNING: Removing unreachable block (ram,0x004714cc) */
/* WARNING: Removing unreachable block (ram,0x004712d4) */
/* WARNING: Removing unreachable block (ram,0x004711ec) */

ulonglong _Qp_mul(ulonglong *param_1,ulonglong *param_2,ulonglong *param_3)

{
  uint uVar1;
  bool bVar2;
  uint uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  longlong lVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  uint local_res783;
  ulonglong local_res787;
  ulonglong local_res7bf [2];
  ulonglong local_res7cf [2];
  undefined1 local_res7df [708];
  
  uVar23 = *param_2;
  uVar22 = param_2[1];
  uVar20 = *param_3;
  uVar21 = param_3[1];
  *(ulonglong *)((ulonglong)(local_res7df + 0x10) | 8) = uVar22;
  local_res787 = *(ulonglong *)((ulonglong)(local_res7df + 0x10) | 8);
  uVar1 = (ushort)(uVar23 >> 0x30) & 0x7fff;
  *(ulonglong *)((ulonglong)local_res7df | 8) = uVar21;
  uVar17 = *(ulonglong *)((ulonglong)local_res7df | 8);
  uVar3 = (ushort)(uVar20 >> 0x30) & 0x7fff;
  uVar7 = (uVar20 ^ uVar23) & 0x8000000000000000;
  uVar4 = uVar23 & 0xffffffffffff;
  uVar6 = uVar20 & 0xffffffffffff;
  uVar14 = uVar4 >> 0x20;
  if ((0xffff8001 < uVar1 - 0x7fff) && (0xffff8001 < uVar3 - 0x7fff)) {
    local_res783 = 0;
LAB_00470eb0:
    uVar12 = (uVar6 & 0x1ffffffffffff) >> 0x11 | 0x80000000;
    uVar14 = uVar14 | 0x10000;
    uVar6 = uVar17 >> 0x31 | (uVar6 & 0x1ffff) << 0xf;
    uVar20 = (uVar17 & 0x1ffffffffffff) >> 0x11;
    lVar10 = (uVar17 & 0x1ffff) * 0x8000;
    uVar4 = uVar4 & 0xffffffff;
    uVar8 = local_res787 >> 0x20;
    local_res787 = local_res787 & 0xffffffff;
    uVar22 = lVar10 * uVar8 + uVar20 * local_res787;
    uVar15 = uVar4 * lVar10 + uVar20 * uVar8;
    uVar16 = uVar15 + uVar6 * local_res787;
    uVar18 = uVar14 * lVar10 + uVar4 * uVar20;
    uVar13 = uVar18 + uVar12 * local_res787;
    uVar17 = uVar13 + uVar6 * uVar8;
    uVar21 = uVar6 * uVar14 + uVar12 * uVar4;
    uVar5 = (uVar22 << 0x20) + lVar10 * local_res787;
    uVar9 = uVar16 + (uVar22 >> 0x20 | (ulonglong)(uVar22 < lVar10 * uVar8) << 0x20);
    uVar11 = uVar9 + (uVar17 << 0x20);
    uVar23 = (uVar5 < uVar22 << 0x20) + uVar11;
    uVar20 = uVar12 * uVar8 + uVar14 * uVar20;
    uVar22 = uVar20 + uVar6 * uVar4;
    uVar19 = uVar22 + (uVar21 << 0x20);
    uVar15 = uVar19 + (ulonglong)(uVar15 < uVar4 * lVar10) + (ulonglong)(uVar16 < uVar15);
    uVar4 = uVar15 + (uVar17 >> 0x20 |
                     (ulonglong)(uVar18 < uVar14 * lVar10) + (ulonglong)(uVar13 < uVar18) +
                     (ulonglong)(uVar17 < uVar13) << 0x20);
    uVar17 = uVar4 + (ulonglong)(uVar9 < uVar16) + (ulonglong)(uVar11 < uVar9);
    uVar4 = (ulonglong)(uVar20 < uVar12 * uVar8) + (ulonglong)(uVar22 < uVar20) + uVar12 * uVar14 +
            ((ulonglong)(uVar21 < uVar6 * uVar14) << 0x20 | uVar21 >> 0x20) +
            (ulonglong)(uVar19 < uVar22) + (ulonglong)(uVar15 < uVar19) +
            (ulonglong)(uVar4 < uVar15) + (ulonglong)(uVar17 < uVar4);
    lVar10 = (ulonglong)uVar1 + (ulonglong)uVar3 + (ulonglong)local_res783;
    uVar6 = lVar10 + 0xffffc001;
    if ((uVar4 & 0x1000000000000) == 0) {
      uVar14 = uVar17 >> 0x3f;
      uVar17 = uVar17 * 2 | uVar23 >> 0x3f;
      uVar4 = uVar4 * 2 | uVar14;
      uVar23 = uVar23 * 2 | uVar5 >> 0x3f;
      uVar5 = uVar5 * 2;
    }
    else {
      uVar6 = lVar10 + 0xffffc002;
    }
    if ((int)uVar6 < 0x7fff) {
      if ((int)uVar6 < 1) {
        if (0x7f < (uint)(1 - uVar6)) {
          *param_1 = uVar7;
          param_1[1] = 0;
          return uVar6;
        }
        uVar8 = uVar6 - 1 & 0x7f;
        uVar14 = uVar4;
        uVar21 = uVar17;
        __ashlti3(uVar4,uVar17,uVar8);
        uVar6 = 1 - uVar6 & 0xffffffff;
        uVar20 = uVar23;
        uVar22 = uVar5;
        __lshrti3(uVar23,uVar5,uVar6);
        uVar14 = uVar14 | uVar20;
        __lshrti3(uVar4,uVar17,uVar6);
        __ashlti3(uVar23,uVar5,uVar8);
        uVar5 = uVar21 | uVar22 | (ulonglong)(uVar5 != 0 || uVar23 != 0);
      }
      else {
        uVar4 = uVar6 << 0x30 | uVar4 & 0xffffffffffff;
        uVar14 = uVar23;
      }
      bVar2 = uVar14 < 0x8000000000000001;
      if (uVar14 == 0x8000000000000000) {
        bVar2 = uVar5 == 0;
      }
      uVar20 = uVar17 + !bVar2;
      uVar14 = (uVar5 == 0 && uVar14 == 0x8000000000000000) & uVar20;
      uVar6 = uVar14 + uVar20;
      uVar4 = uVar4 + (uVar20 < uVar17) + (ulonglong)(uVar6 < uVar14);
    }
    else {
      uVar6 = 0;
      uVar4 = 0x7fff000000000000;
    }
    *param_1 = uVar7 | uVar4;
    param_1[1] = uVar6;
    return uVar4;
  }
  *(ulonglong *)((ulonglong)local_res7cf | 8) = uVar22;
  uVar5 = *(ulonglong *)((ulonglong)local_res7cf | 8);
  uVar22 = uVar23 & 0x7fffffffffffffff;
  *(ulonglong *)((ulonglong)local_res7bf | 8) = uVar21;
  bVar2 = 0x7ffeffffffffffff < uVar22;
  if (uVar22 == 0x7fff000000000000) {
    bVar2 = uVar5 != 0;
  }
  if (bVar2) {
    *param_1 = uVar23 | 0x800000000000;
    param_1[1] = local_res787;
    return 0x800000000000;
  }
  uVar21 = *(ulonglong *)((ulonglong)local_res7bf | 8);
  uVar8 = uVar20 & 0x7fffffffffffffff;
  bVar2 = 0x7ffeffffffffffff < uVar8;
  if (uVar8 == 0x7fff000000000000) {
    bVar2 = uVar21 != 0;
  }
  if (bVar2) {
    *param_1 = uVar20 | 0x800000000000;
    param_1[1] = uVar17;
    return 0x800000000000;
  }
  if (uVar5 == 0 && uVar22 == 0x7fff000000000000) {
    uVar21 = uVar21 | uVar8;
  }
  else {
    if (uVar21 != 0 || uVar8 != 0x7fff000000000000) {
      if ((uVar5 == 0 && uVar22 == 0) || (uVar21 == 0 && uVar8 == 0)) {
        *param_1 = uVar7;
        param_1[1] = 0;
        return uVar8;
      }
      local_res7bf[0] = uVar20;
      local_res7cf[0] = uVar23;
      if (uVar22 < 0x1000000000000) {
        if (local_res787 == 0 && uVar4 == 0) {
          uVar14 = 0x80;
        }
        else {
          uVar14 = local_res787;
          __clzdi2();
          uVar20 = uVar4;
          __clzdi2();
          uVar14 = uVar14 + 0x40;
          if (uVar4 != 0) {
            uVar14 = uVar20;
          }
        }
        uVar14 = uVar14 - 0xf & 0xff;
        __ashlti3(uVar4,local_res787,uVar14);
        local_res783 = 1 - (int)uVar14;
        uVar14 = uVar4 >> 0x20;
      }
      else {
        local_res783 = 0;
      }
      if (uVar8 < 0x1000000000000) {
        if (uVar17 == 0 && uVar6 == 0) {
          uVar20 = 0x80;
        }
        else {
          uVar20 = uVar17;
          __clzdi2();
          uVar21 = uVar6;
          __clzdi2();
          uVar20 = uVar20 + 0x40;
          if (uVar6 != 0) {
            uVar20 = uVar21;
          }
        }
        uVar20 = uVar20 - 0xf & 0xff;
        __ashlti3(uVar6,uVar17,uVar20);
        local_res783 = (local_res783 - (int)uVar20) + 1;
      }
      goto LAB_00470eb0;
    }
    uVar21 = uVar5 | uVar22;
  }
  if (uVar21 == 0) {
    *param_1 = 0x7fff800000000000;
    param_1[1] = 0;
    return 0x7fff800000000000;
  }
  *param_1 = uVar7 | 0x7fff000000000000;
  param_1[1] = 0;
  return uVar21;
}

