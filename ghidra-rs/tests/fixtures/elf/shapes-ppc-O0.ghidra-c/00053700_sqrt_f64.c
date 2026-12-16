
/* WARNING: Unknown calling convention */

f64 sqrt_f64(f64 x)

{
  bool bVar1;
  bool bVar2;
  uint uVar3;
  ulonglong uVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  int iVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  bool bVar16;
  uint local_18;
  uint local_10;
  int iStack_c;
  
  local_10 = (uint)((ulonglong)x >> 0x20);
                    /* Unresolved local var: u64 ix@[???]
                       Unresolved local var: u64 top@[???]
                       Unresolved local var: u64 m@[???]
                       Unresolved local var: struct_{_u32,_u64_} r@[???]
                       Unresolved local var: struct_{_u32,_u64_} s@[???]
                       Unresolved local var: struct_{_u32,_u64_} d@[???]
                       Unresolved local var: struct_{_u32,_u64_} u@[???]
                       Unresolved local var: u64 d1@[???]
                       Unresolved local var: u64 d2@[???]
                       Unresolved local var: f64 y@[???] */
  uVar4 = (ulonglong)local_10;
  uVar3 = local_10 >> 0x14;
  bVar16 = uVar3 < 0x7ff;
  bVar2 = true;
  bVar1 = true;
  iStack_c = SUB84(x,0);
  if (uVar3 - 0x7ff < 0xfffff802) {
    if (!bVar16) goto LAB_00053740;
LAB_0005377c:
    bVar2 = false;
    if (!bVar16) goto LAB_00053784;
LAB_00053744:
    if (!bVar1) goto LAB_00053750;
LAB_00053794:
    uVar9 = 0x10000;
    if (((double)x == 0.0) ||
       (uVar9 = 0x7ff00000, ((ulonglong)x & 0xffffffff) == 0 && uVar4 == 0x7ff00000))
    goto LAB_00053984;
    bVar1 = true;
    if (uVar4 < 0x7ff00001) {
      if (uVar4 != 0x7ff00000) goto LAB_000537c4;
LAB_000537f0:
      if (iStack_c != 0) goto LAB_000537cc;
    }
    else {
      bVar1 = false;
      if (uVar4 == 0x7ff00000) goto LAB_000537f0;
LAB_000537c4:
      if (!bVar1) {
LAB_000537cc:
        return (f64)CONCAT44(0x10000,local_10);
      }
    }
    local_18 = (uint)((ulonglong)((double)x * 4503599627370496.0) >> 0x20);
    uVar4 = (ulonglong)local_18;
    uVar9 = (ulonglong)((double)x * 4503599627370496.0) & 0xffffffff;
    bVar1 = false;
    bVar2 = true;
    if (((local_18 >> 0x14) - 0x34 & 1) == 0) goto LAB_00053828;
LAB_00053758:
    uVar8 = (uVar9 & 0x3fffff) << 10;
    if (bVar1) goto LAB_00053760;
LAB_00053830:
    uVar9 = (uVar4 & 0x1fffff) << 10 | uVar9 >> 0x16;
  }
  else {
    bVar1 = false;
    if (bVar16) goto LAB_0005377c;
LAB_00053740:
    if (bVar16) goto LAB_00053744;
LAB_00053784:
    if (bVar2) goto LAB_00053794;
LAB_00053750:
    uVar9 = (ulonglong)x & 0xffffffff;
    bVar1 = (uVar3 & 1) == 0;
    bVar2 = bVar1;
    if (!bVar1) goto LAB_00053758;
LAB_00053828:
    uVar8 = (uVar9 & 0x1fffff) << 0xb;
    if (!bVar2) goto LAB_00053830;
LAB_00053760:
    uVar9 = (uVar4 & 0x1fffff) << 0xb | uVar9 >> 0x15 | 0x80000000;
  }
  lVar5 = (ulonglong)*(ushort *)(__anon_939530495 + ((uint)(uVar4 >> 0xd) & 0xfe)) * 0x10000;
  uVar4 = uVar9 * lVar5 >> 0x20;
  uVar13 = -(uVar4 * lVar5 >> 0x20) - 0x40000000;
  lVar5 = ((uVar13 & 0xffffffff) * lVar5 >> 0x20 & 0x7fffffff) * 2;
  lVar5 = (lVar5 * (-((uVar4 * (uVar13 & 0xffffffff) >> 0x20 & 0x7fffffff) * 2 * lVar5 >> 0x20) -
                    0x40000000 & 0xffffffff) >> 0x20 & 0x7fffffff) * 2;
  uVar4 = lVar5 * uVar8 >> 0x20;
  uVar13 = (longlong)(int)lVar5 * (longlong)(int)uVar9;
  uVar10 = uVar13 + uVar4;
  uVar12 = (lVar5 * uVar9 >> 0x20) + (ulonglong)CARRY8(uVar13,uVar4);
  uVar4 = (uVar10 & 0xffffffff) * lVar5 >> 0x20;
  iVar11 = (int)uVar12;
  uVar13 = (longlong)iVar11 * (longlong)(int)lVar5;
  lVar6 = uVar13 + uVar4;
  uVar9 = -lVar6;
  uVar14 = -(((uVar12 & 0xffffffff) * lVar5 >> 0x20) + (ulonglong)CARRY8(uVar13,uVar4) +
            (ulonglong)(lVar6 != 0)) - 0x40000000;
  uVar13 = (uVar10 & 0xffffffff) * (uVar9 & 0xffffffff) >> 0x20;
  uVar7 = (longlong)iVar11 * (longlong)(int)uVar9;
  uVar15 = ((uVar12 & 0xffffffff) * (uVar9 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar7,uVar13);
  uVar4 = 0;
  uVar9 = (longlong)iVar11 * (longlong)(int)uVar14;
  uVar7 = ((uVar10 & 0xffffffff) * (uVar14 & 0xffffffff) >> 0x20) +
          (ulonglong)CARRY8((longlong)(int)uVar10 * (longlong)(int)uVar14,uVar7 + uVar13);
  uVar10 = uVar15 + uVar7;
  uVar13 = uVar9 + uVar10;
  uVar9 = ((uVar12 & 0xffffffff) * (uVar14 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar15,uVar7)
          + (ulonglong)CARRY8(uVar9,uVar10) + -1 + (ulonglong)(1 < uVar13);
  uVar7 = (uVar9 & 0x1ff) << 0x17 | (uVar13 - 2 & 0xffffffff) >> 9;
  uVar13 = (uVar9 & 0xffffffff) >> 9;
  iVar11 = (int)uVar7;
  uVar10 = (longlong)iVar11 * (longlong)iVar11 + uVar7;
  uVar9 = (uVar7 * uVar7 >> 0x20) + (longlong)iVar11 * (longlong)(int)uVar13 * 2 +
          (uVar8 & 0x3fffff) * -0x400 + uVar13 +
          (ulonglong)CARRY8((longlong)iVar11 * (longlong)iVar11,uVar7);
  uVar8 = uVar7 + uVar10;
  uVar13 = uVar13 + uVar9 + (ulonglong)CARRY8(uVar7,uVar10) +
           (ulonglong)(0xfffffffffffffffe < uVar8);
  if (uVar8 != 0xffffffffffffffff || uVar13 != 0) {
                    /* Unresolved local var: u64 tiny@[???]
                       Unresolved local var: f64 t@[???] */
    uVar9 = (uVar13 ^ uVar9) & 0x80000000;
    uVar4 = uVar9 | 0x100000;
  }
LAB_00053984:
  return (f64)CONCAT44((int)uVar9,(int)uVar4);
}

