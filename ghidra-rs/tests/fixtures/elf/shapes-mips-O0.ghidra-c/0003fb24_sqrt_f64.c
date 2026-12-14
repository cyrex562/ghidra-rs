
f64 sqrt_f64(f64 x)

{
  ushort uVar1;
  longlong lVar2;
  bool bVar3;
  longlong lVar4;
  ulonglong uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  double in_f0_1;
  f64 fVar13;
  
                    /* Unresolved local var: u64 ix@[???]
                       Unresolved local var: u64 top@[???]
                       Unresolved local var: u64 m@[???]
                       Unresolved local var: struct_{_u32,_u64_} r@[???]
                       Unresolved local var: struct_{_u32,_u64_} s@[???]
                       Unresolved local var: struct_{_u32,_u64_} d@[???]
                       Unresolved local var: struct_{_u32,_u64_} u@[???]
                       Unresolved local var: u64 d1@[???]
                       Unresolved local var: f64 y@[???]
                       Unresolved local var: u64 d2@[???] */
  uVar9 = (uint)((ulonglong)in_f0_1 >> 0x20);
  uVar7 = uVar9 >> 0x14;
  if (uVar7 - 0x7ff < uVar7 || uVar7 - 0x7ff < 0xfffff802) {
    if (in_f0_1 == 0.0) {
      return (f64)in_f0_1;
    }
    if (SUB84(in_f0_1,0) == 0 && (uVar9 ^ 0x7ff00000) == 0) {
      return (f64)in_f0_1;
    }
    bVar3 = uVar9 >> 0x14 < 0x7ff;
    if ((uVar9 ^ 0x7ff00000) == 0) {
      bVar3 = SUB84(in_f0_1,0) == 0;
    }
    if (!bVar3) {
      return (f64)((in_f0_1 - in_f0_1) / 0.0);
    }
    in_f0_1 = in_f0_1 * 4503599627370496.0;
    uVar7 = (uint)((ulonglong)in_f0_1 >> 0x34) - 0x34;
  }
  uVar11 = (uint)((ulonglong)in_f0_1 >> 0x20);
  uVar8 = SUB84(in_f0_1,0);
  uVar9 = (uVar11 & 0x1fffff) << 10 | uVar8 >> 0x16;
  if ((uVar7 & 1) == 0) {
    uVar9 = uVar11 << 0xb | uVar8 >> 0x15 | 0x80000000;
  }
  uVar1 = *(ushort *)(__anon_973085890 + (uVar11 >> 0xd & 0xfe));
  uVar11 = (uint)((ulonglong)uVar9 * (ulonglong)uVar1 * 0x10000 >> 0x20);
  uVar10 = 0xc0000000 - (int)((ulonglong)uVar11 * (ulonglong)uVar1 * 0x10000 >> 0x20);
  uVar6 = (int)((ulonglong)uVar10 * (ulonglong)uVar1 * 0x10000 >> 0x20) << 1;
  uVar12 = uVar8 << 10;
  if ((uVar7 & 1) == 0) {
    uVar12 = uVar8 << 0xb;
  }
  uVar8 = (int)((ulonglong)uVar6 *
                (ulonglong)
                (0xc0000000 -
                (int)((ulonglong)(uint)((int)((ulonglong)uVar11 * (ulonglong)uVar10 >> 0x20) << 1) *
                      (ulonglong)uVar6 >> 0x20)) >> 0x20) << 1;
  uVar5 = (ulonglong)uVar8 * (ulonglong)uVar9 + ((ulonglong)uVar8 * (ulonglong)uVar12 >> 0x20);
  uVar11 = (uint)(uVar5 >> 0x20);
  uVar9 = (uint)((ulonglong)uVar11 * (ulonglong)uVar8);
  uVar6 = uVar9 + (int)((uVar5 & 0xffffffff) * (ulonglong)uVar8 >> 0x20);
  uVar8 = 0xc0000000 -
          ((int)((ulonglong)uVar11 * (ulonglong)uVar8 >> 0x20) + (uint)(uVar6 < uVar9) +
          (uint)(uVar6 != 0));
  lVar2 = (ulonglong)uVar11 * (ulonglong)uVar8;
  uVar9 = (uint)lVar2;
  lVar4 = (ulonglong)uVar11 * (ulonglong)-uVar6 + ((uVar5 & 0xffffffff) * (ulonglong)-uVar6 >> 0x20)
  ;
  uVar8 = (uint)(lVar4 + (uVar5 & 0xffffffff) * (ulonglong)uVar8 >> 0x20);
  uVar11 = uVar9 + uVar8;
  uVar9 = ((int)((ulonglong)lVar2 >> 0x20) + (uint)(uVar8 < (uint)((ulonglong)lVar4 >> 0x20)) +
           (uint)(uVar11 < uVar9) + (uint)(uVar11 - 2 < uVar11)) - 1;
  uVar8 = uVar9 >> 9;
  uVar11 = uVar11 - 2 >> 9 | uVar9 * 0x800000;
  uVar9 = (uint)((ulonglong)uVar11 * (ulonglong)uVar11);
  uVar6 = uVar9 + uVar11;
  uVar10 = uVar11 + uVar6;
  uVar9 = (int)((ulonglong)uVar11 * (ulonglong)uVar11 >> 0x20) + uVar8 * uVar11 * 2 +
          uVar12 * -0x400 + uVar8 + (uint)(uVar6 < uVar9);
  uVar12 = -((int)uVar9 >> 0x1f) + uVar11;
  fVar13 = (f64)CONCAT44(uVar8 + (uVar12 < (uint)-((int)uVar9 >> 0x1f)) & 0xfffff |
                         uVar7 * 0x80000 + 0x1ff80000 & 0xfff00000,uVar12);
  uVar7 = uVar8 + uVar9 + (uint)(uVar10 < uVar11) + (uint)(uVar10 == 0xffffffff);
  if (uVar10 != 0xffffffff || uVar7 != 0) {
                    /* Unresolved local var: u64 tiny@[???]
                       Unresolved local var: f64 t@[???] */
    fVar13 = (f64)((double)fVar13 +
                  (double)((ulonglong)((uVar7 ^ uVar9) & 0x80000000 | 0x100000) << 0x20));
  }
  return fVar13;
}

