
double __cdecl sqrt(double param_1)

{
  ushort uVar1;
  uint uVar2;
  longlong lVar3;
  ulonglong uVar4;
  longlong lVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  double dVar14;
  uint uStack_2c;
  int local_28;
  uint uStack_24;
  
  uStack_24 = (uint)((ulonglong)param_1 >> 0x20);
  local_28 = SUB84(param_1,0);
  uVar9 = uStack_24 >> 0x14;
  if (0x7fe < uVar9 || (0x7fe < uVar9) < (uVar9 - 0x7ff < 0xfffff802)) {
    if (param_1 == INFINITY || param_1 == 0.0) {
      return param_1;
    }
    if (0x7ff00000 < uStack_24 || 0x7ff00000 - uStack_24 < (uint)(local_28 != 0)) {
      return (param_1 - param_1) / 0.0;
    }
    param_1 = param_1 * 4503599627370496.0;
    uVar9 = (uint)((ulonglong)param_1 >> 0x34) - 0x34;
  }
  uVar12 = (uint)((ulonglong)((longlong)param_1 << 0xb) >> 0x20) | 0x80000000;
  uVar8 = (uint)((longlong)param_1 << 0xb);
  if ((uVar9 & 1) != 0) {
    uVar12 = (uint)((ulonglong)((longlong)param_1 << 10) >> 0x20) & 0x7fffffff;
    uVar8 = (uint)((longlong)param_1 << 10);
  }
  uVar1 = *(ushort *)(&DAT_00439938 + ((uint)((ulonglong)param_1 >> 0x2d) & 0xfe));
  uVar6 = (uint)((ulonglong)uVar12 * (ulonglong)uVar1 * 0x10000 >> 0x20);
  uVar10 = 0xc0000000 - (int)((ulonglong)uVar6 * (ulonglong)uVar1 * 0x10000 >> 0x20);
  uVar2 = (int)((ulonglong)uVar10 * (ulonglong)uVar1 * 0x10000 >> 0x20) * 2;
  uVar2 = (int)((ulonglong)uVar2 *
                (ulonglong)
                (0xc0000000 -
                (int)((ulonglong)(uint)((int)((ulonglong)uVar6 * (ulonglong)uVar10 >> 0x20) * 2) *
                      (ulonglong)uVar2 >> 0x20)) >> 0x20) * 2;
  uVar4 = (ulonglong)uVar2 * (ulonglong)uVar12 + ((ulonglong)uVar2 * (ulonglong)uVar8 >> 0x20);
  uVar10 = (uint)(uVar4 >> 0x20);
  lVar3 = (ulonglong)uVar10 * (ulonglong)uVar2 + ((uVar4 & 0xffffffff) * (ulonglong)uVar2 >> 0x20);
  iVar11 = (int)lVar3;
  uVar12 = -iVar11;
  uVar6 = (-0x40000000 - (int)((ulonglong)lVar3 >> 0x20)) - (uint)(iVar11 != 0);
  lVar5 = (ulonglong)uVar10 * (ulonglong)uVar12 + ((uVar4 & 0xffffffff) * (ulonglong)uVar12 >> 0x20)
  ;
  uVar13 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar3 = (uVar4 & 0xffffffff) * (ulonglong)uVar6;
  uVar7 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar12 = (uint)CARRY4((uint)lVar3,(uint)lVar5);
  uVar2 = uVar7 + uVar13;
  uVar4 = ((ulonglong)uVar10 * (ulonglong)uVar6 +
          (ulonglong)CONCAT14(CARRY4(uVar7,uVar13) || CARRY4(uVar2,uVar12),uVar2 + uVar12)) - 2 >> 9
  ;
  lVar3 = (uVar4 & 0xffffffff) * (uVar4 & 0xffffffff);
  lVar3 = uVar4 + CONCAT44((int)((ulonglong)lVar3 >> 0x20) + (int)uVar4 * (int)(uVar4 >> 0x20) * 2 +
                           uVar8 * -0x400,(int)lVar3);
  uVar8 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar3 = lVar3 + uVar4;
  uVar12 = (uint)((ulonglong)(lVar3 + 1) >> 0x20);
  lVar5 = uVar4 + (uint)-((int)uVar8 >> 0x1f);
  dVar14 = (double)CONCAT44(uVar9 * 0x80000 + 0x1ff80000 & 0xfff00000 |
                            (uint)((ulonglong)lVar5 >> 0x20) & 0xfffff,(int)lVar5);
  if ((int)lVar3 != -1 || uVar12 != 0) {
    dVar14 = dVar14 + (double)((ulonglong)(((uVar12 ^ uVar8) & 0x80000000) + 0x100000) << 0x20);
  }
  return dVar14;
}

