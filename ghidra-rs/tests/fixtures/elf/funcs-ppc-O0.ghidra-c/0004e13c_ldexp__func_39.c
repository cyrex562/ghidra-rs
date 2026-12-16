
/* WARNING: Restarted to delay deadcode elimination for space: stack */

void ldexp__func_39(f128 *x,i32 n)

{
  bool bVar1;
  uint uVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *b;
  compiler_rt_f128__struct_0_Abi__struct_1 *a;
  undefined4 uVar3;
  uint uVar4;
  compiler_rt_comparef_Order cVar6;
  longlong lVar5;
  uint uVar7;
  ulonglong uVar8;
  ulonglong in_r5;
  longlong lVar9;
  ulonglong uVar10;
  uint uVar11;
  int iVar12;
  uint uVar13;
  uint uVar15;
  ulonglong uVar14;
  ulonglong uVar16;
  ulonglong uVar17;
  uint uVar18;
  int local_e0 [16];
  int local_a0 [28];
  uint local_30 [12];
  
                    /* Unresolved local var: u128 mantissa_mask@[???]
                       Unresolved local var: i32 exponent@[???] */
  uVar13 = *(uint *)(n + 0xc);
  uVar2 = *(uint *)(n + 8);
  b = *(compiler_rt_f128__struct_0_Abi__struct_1 **)(n + 4);
  a = *(compiler_rt_f128__struct_0_Abi__struct_1 **)n;
  cVar6 = __cmptf2(a,b);
  if ((cVar6 != eq) || (((uint)a & 0x7fff0000) == 0x7fff0000)) {
    uVar3 = *(undefined4 *)(n + 8);
    *(undefined4 *)((int)x + 0xc) = *(undefined4 *)(n + 0xc);
    *(undefined4 *)((int)x + 8) = uVar3;
    uVar3 = *(undefined4 *)n;
    *(undefined4 *)((int)x + 4) = *(undefined4 *)(n + 4);
    *(undefined4 *)x = uVar3;
    return;
  }
  uVar15 = uVar2 << 1 | uVar13 >> 0x1f;
  uVar7 = (int)a << 1 | (uint)b >> 0x1f;
  uVar11 = (int)b << 1 | uVar2 >> 0x1f;
  if (uVar7 == 0) {
    lVar5 = LZCOUNT(uVar11) + 0x20;
    bVar1 = uVar11 == 0;
    if (uVar15 == 0) goto LAB_0004e238;
LAB_0004e1f4:
    lVar9 = LZCOUNT(uVar15);
    uVar8 = (ulonglong)((uint)a >> 0x10) & 0x7fff;
    if (bVar1) goto LAB_0004e24c;
  }
  else {
    lVar5 = LZCOUNT(uVar7);
    bVar1 = uVar11 == 0 && uVar7 == 0;
    if (uVar15 != 0) goto LAB_0004e1f4;
LAB_0004e238:
    lVar9 = LZCOUNT(uVar13 << 1) + 0x20;
    uVar8 = (ulonglong)((uint)a >> 0x10) & 0x7fff;
    if (bVar1) {
LAB_0004e24c:
      lVar5 = lVar9 + 0x40;
    }
  }
  uVar15 = (uint)in_r5;
  if (uVar8 == 0) {
    uVar8 = 0xf - lVar5;
  }
  iVar12 = (int)uVar8;
  if ((int)uVar15 < 0) {
    uVar7 = (uint)a & 0x80000000;
    uVar11 = (uint)-in_r5;
    if (-iVar12 < (int)uVar15) {
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)x + 4) = b;
      iVar12 = (uVar11 & 0xffff) * -0x10000;
LAB_0004e30c:
      *(uint *)((int)x + 8) = uVar2;
      *(int *)x = (int)&a->hi + iVar12;
      *(uint *)((int)x + 0xc) = uVar13;
      return;
    }
                    /* Unresolved local var: u7 shift@[???]
                       Unresolved local var: bool exact_tie@[???]
                       Unresolved local var: u128 result@[???] */
    if (-0x70 - iVar12 <= (int)uVar15) {
      lVar9 = 1 - (in_r5 + uVar8);
      lVar5 = -in_r5;
      if ((int)lVar9 <= (int)uVar11) {
        lVar5 = lVar9;
      }
      if (uVar13 == 0) {
        uVar15 = 0x40 - (int)LZCOUNT(uVar2 - 1 & ~uVar2);
      }
      else {
        uVar15 = 0x20 - (int)LZCOUNT(uVar13 - 1 & ~uVar13);
      }
      if (b == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
        iVar12 = 0x40 - (int)LZCOUNT((uint)((int)&a[-1].lo + 7) & ~(uint)a);
      }
      else {
        iVar12 = 0x20 - (int)LZCOUNT((uint)((int)&b[-1].lo + 7) & ~(uint)b);
      }
      if (uVar13 == 0 && uVar2 == 0) {
        uVar15 = iVar12 + 0x40;
      }
      uVar11 = (uint)(lVar5 - 1U);
      iVar12 = -((uint)((lVar5 - 1U & 0xffffffff) >> 3) & 0xc);
      uVar18 = uVar11 & 0x1f;
      uVar4 = 0x20 - uVar18;
      uVar13 = *(uint *)((int)local_30 + iVar12 + 4);
      uVar2 = *(uint *)((int)local_30 + iVar12 + 8);
      uVar14 = (ulonglong)
               (uVar2 << (uVar4 & 0x3f) | *(uint *)((int)local_30 + iVar12 + 0xc) >> uVar18);
      uVar16 = (ulonglong)(uVar13 << (uVar4 & 0x3f) | uVar2 >> uVar18);
      uVar10 = (ulonglong)(*(uint *)((int)local_30 + iVar12) << (uVar4 & 0x3f) | uVar13 >> uVar18);
      uVar8 = (ulonglong)(0xfffffffffffffffe < uVar14);
      uVar17 = uVar16 + uVar8;
      uVar8 = (ulonglong)CARRY8(uVar16,uVar8);
      uVar16 = uVar10 + uVar8;
      uVar13 = (*(uint *)((int)local_30 + iVar12) >> uVar18) + (uint)CARRY8(uVar10,uVar8);
      *(uint *)((int)x + 0xc) =
           ((uint)((uVar17 & 0xffffffff) << 0x1f) | (uint)((uVar14 + 1 & 0xffffffff) >> 1)) &
           ~(uint)(uVar15 == (uVar11 & 0x7f));
      *(uint *)((int)x + 4) = uVar13 * -0x80000000 | (uint)((uVar16 & 0xffffffff) >> 1);
      *(uint *)x = uVar13 >> 1 | uVar7;
      *(uint *)((int)x + 8) =
           (uint)((uVar17 & 0xffffffff) >> 1) | (int)((uVar16 & 0xffffffff) << 1) << 0x1e;
      return;
    }
    *(undefined4 *)((int)x + 0xc) = 0;
    *(undefined4 *)((int)x + 4) = 0;
  }
  else {
    uVar7 = (uint)a & 0x80000000;
    if ((int)uVar15 <= 0x7ffe - iVar12) {
      if ((longlong)(uVar8 + in_r5) < 1) {
        uVar11 = (uint)((in_r5 & 0xffffffff) >> 3) & 0xc;
        uVar15 = uVar15 & 0x1f;
        uVar18 = 0x20 - uVar15;
        iVar12 = *(int *)((int)local_e0 + uVar11);
        uVar13 = *(uint *)((int)local_e0 + uVar11 + 4);
        uVar2 = *(uint *)((int)local_e0 + uVar11 + 8);
        uVar11 = *(uint *)((int)local_e0 + uVar11 + 0xc);
        *(uint *)((int)x + 0xc) = uVar11 << uVar15;
        *(uint *)((int)x + 4) = uVar13 << uVar15 | uVar2 >> (uVar18 & 0x3f);
        *(uint *)x = iVar12 << uVar15 | uVar13 >> (uVar18 & 0x3f) | uVar7;
        *(uint *)((int)x + 8) = uVar2 << uVar15 | uVar11 >> (uVar18 & 0x3f);
        return;
      }
      if (iVar12 < 1) {
                    /* Unresolved local var: u128 result@[???] */
        uVar15 = (uint)((1 - uVar8 & 0xffffffff) >> 3) & 0xc;
        uVar11 = (uint)(1 - uVar8) & 0x1f;
        uVar18 = 0x20 - uVar11;
        iVar12 = *(int *)((int)local_a0 + uVar15);
        uVar13 = *(uint *)((int)local_a0 + uVar15 + 0xc);
        uVar2 = *(uint *)((int)local_a0 + uVar15 + 8);
        uVar15 = *(uint *)((int)local_a0 + uVar15 + 4);
        *(uint *)((int)x + 0xc) = uVar13 << uVar11;
        *(uint *)((int)x + 4) = uVar15 << uVar11 | uVar2 >> (uVar18 & 0x3f);
        *(uint *)x = (uint)((uVar8 + in_r5 & 0xffffffff) << 0x10) |
                     (iVar12 << uVar11 | uVar15 >> (uVar18 & 0x3f)) & 0xffff | uVar7;
        *(uint *)((int)x + 8) = uVar2 << uVar11 | uVar13 >> (uVar18 & 0x3f);
        return;
      }
      iVar12 = (int)((in_r5 & 0xffff) << 0x10);
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)x + 4) = b;
      goto LAB_0004e30c;
    }
    *(undefined4 *)((int)x + 0xc) = 0;
    *(undefined4 *)((int)x + 4) = 0;
    uVar7 = uVar7 | 0x7fff0000;
  }
  *(uint *)x = uVar7;
  *(undefined4 *)((int)x + 8) = 0;
  return;
}

