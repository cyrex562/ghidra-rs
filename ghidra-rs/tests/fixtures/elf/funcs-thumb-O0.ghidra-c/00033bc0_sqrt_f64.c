
/* WARNING: Unknown calling convention */

f64 sqrt_f64(f64 x)

{
  ushort uVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  bool bVar13;
  f64 fVar14;
  
                    /* Unresolved local var: u64 ix@[???]
                       Unresolved local var: u64 top@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: struct_{_u32,_u64_} r@[???]
                       Unresolved local var: struct_{_u32,_u64_} s@[???]
                       Unresolved local var: struct_{_u32,_u64_} d@[???]
                       Unresolved local var: struct_{_u32,_u64_} u@[???]
                       Unresolved local var: u64 m@[???]
                       Unresolved local var: u64 d1@[???]
                       Unresolved local var: u64 d2@[???]
                       Unresolved local var: f64 y@[???] */
  uVar7 = (uint)((ulonglong)x >> 0x20);
  uVar6 = -(uint)(uVar7 >> 0x14 < 0x7ff);
  bVar13 = 0xfffff801 < (uVar7 >> 0x14) - 0x7ff;
  uVar5 = uVar6 - (!bVar13 - 1);
  if (uVar6 + 1 < (uint)bVar13) {
    uVar7 = uVar7 >> 0x14;
  }
  else {
    if ((double)x != 0.0) {
      uVar5 = 0x7ff00000;
      uVar6 = uVar7 ^ 0x7ff00000;
    }
    if ((double)x == 0.0 || SUB84(x,0) == 0 && uVar6 == 0) {
      return x;
    }
    if (uVar5 < uVar7 || uVar7 - uVar5 < (uint)(SUB84(x,0) != 0)) {
      return (f64)(((double)x - (double)x) / 0.0);
    }
    x = (f64)((double)x * 4503599627370496.0);
    uVar7 = (uint)((ulonglong)x >> 0x34) - 0x34;
  }
  uVar11 = (uint)((ulonglong)x >> 0x20);
  uVar5 = SUB84(x,0);
  bVar13 = (uVar7 & 1) == 0;
  uVar6 = (uVar11 & 0x1fffff) << 10 | uVar5 >> 0x16;
  if (bVar13) {
    uVar6 = uVar11 << 0xb | uVar5 >> 0x15 | 0x80000000;
  }
  uVar1 = *(ushort *)(__anon_1006639863 + ((uVar11 & 0x1fffff) >> 0xe) * 2);
  uVar9 = (uint)((ulonglong)uVar1 * 0x10000 * (ulonglong)uVar6 >> 0x20);
  uVar8 = 0xc0000000 - (int)((ulonglong)uVar1 * 0x10000 * (ulonglong)uVar9 >> 0x20);
  uVar11 = (int)((ulonglong)uVar1 * 0x10000 * (ulonglong)uVar8 >> 0x20) << 1;
  uVar11 = (int)((ulonglong)
                 (0xc0000000 -
                 (int)((ulonglong)uVar11 *
                       (ulonglong)(uint)((int)((ulonglong)uVar8 * (ulonglong)uVar9 >> 0x20) << 1) >>
                      0x20)) * (ulonglong)uVar11 >> 0x20) << 1;
  uVar8 = uVar5 << 10;
  if (bVar13) {
    uVar8 = uVar5 << 0xb;
  }
  uVar2 = (ulonglong)uVar6 * (ulonglong)uVar11 + ((ulonglong)uVar8 * (ulonglong)uVar11 >> 0x20);
  uVar9 = (uint)(uVar2 >> 0x20);
  lVar3 = (ulonglong)uVar11 * (ulonglong)uVar9 + ((ulonglong)uVar11 * (uVar2 & 0xffffffff) >> 0x20);
  iVar10 = (int)lVar3;
  uVar6 = -iVar10;
  uVar5 = 0xc0000000 - ((int)((ulonglong)lVar3 >> 0x20) + (uint)(iVar10 != 0));
  lVar3 = (ulonglong)uVar6 * (ulonglong)uVar9 + ((ulonglong)uVar6 * (uVar2 & 0xffffffff) >> 0x20);
  uVar11 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar4 = (ulonglong)uVar5 * (uVar2 & 0xffffffff);
  uVar6 = (uint)((ulonglong)lVar4 >> 0x20);
  bVar13 = CARRY4((uint)lVar4,(uint)lVar3);
  lVar3 = (ulonglong)uVar5 * (ulonglong)uVar9 +
          (ulonglong)
          CONCAT14(CARRY4(uVar11,uVar6) || CARRY4(uVar11 + uVar6,(uint)bVar13),
                   uVar11 + uVar6 + (uint)bVar13);
  uVar6 = (uint)lVar3;
  uVar11 = (int)((ulonglong)lVar3 >> 0x20) - (uint)(uVar6 < 2);
  uVar9 = uVar6 - 2 >> 9 | uVar11 * 0x800000;
  uVar6 = uVar11 >> 9;
  uVar5 = (uint)((ulonglong)uVar9 * (ulonglong)uVar9);
  uVar12 = uVar5 + uVar9;
  uVar5 = uVar9 * uVar6 + uVar9 * uVar6 + (int)((ulonglong)uVar9 * (ulonglong)uVar9 >> 0x20) +
          uVar8 * -0x400 + (uVar11 >> 9) + (uint)CARRY4(uVar5,uVar9);
  uVar11 = uVar9 + uVar12;
  uVar8 = uVar6 + uVar5 + (uint)CARRY4(uVar9,uVar12) + (uint)(0xfffffffe < uVar11);
  fVar14 = (f64)CONCAT44(uVar6 + CARRY4(uVar9,-((int)uVar5 >> 0x1f)) & 0xfffff |
                         uVar7 * 0x80000 + 0x1ff80000 & 0xfff00000,uVar9 + -((int)uVar5 >> 0x1f));
                    /* Unresolved local var: u64 tiny@[???]
                       Unresolved local var: f64 t@[???] */
  if (uVar11 != 0xffffffff || uVar8 != 0) {
    fVar14 = (f64)((double)fVar14 +
                  (double)((ulonglong)((uVar8 ^ uVar5) & 0x80000000 | 0x100000) << 0x20));
  }
  return fVar14;
}

