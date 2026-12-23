
uint FUN_1000af20(void)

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
  bool bVar12;
  double in_d0;
  
  uVar7 = (uint)((ulonglong)in_d0 >> 0x20);
  iVar10 = SUB84(in_d0,0);
  uVar6 = -(uint)(uVar7 >> 0x14 < 0x7ff);
  bVar12 = 0xfffff801 < (uVar7 >> 0x14) - 0x7ff;
  uVar5 = (uVar6 + 1) - (uint)!bVar12;
  if (uVar6 + 1 < (uint)bVar12) {
    uVar7 = uVar7 >> 0x14;
  }
  else {
    if (in_d0 != 0.0) {
      uVar5 = 0x7ff00000;
      uVar6 = uVar7 ^ 0x7ff00000;
    }
    if (in_d0 == 0.0 || uVar6 == 0 && iVar10 == 0) {
      return uVar5;
    }
    if (uVar5 < uVar7 || uVar7 - uVar5 < (uint)(iVar10 != 0)) {
      return (uVar7 - uVar5) - (uint)(iVar10 == 0);
    }
    in_d0 = in_d0 * 4503599627370496.0;
    uVar7 = (uint)((ulonglong)in_d0 >> 0x34) - 0x34;
  }
  uVar5 = (uint)((ulonglong)in_d0 >> 0x20);
  uVar8 = SUB84(in_d0,0);
  uVar6 = (uVar5 & 0x1fffff) << 10 | uVar8 >> 0x16;
  uVar1 = *(ushort *)(&DAT_1002cd90 + ((uVar5 & 0x1fffff) >> 0xe) * 2);
  bVar12 = (uVar7 & 1) == 0;
  if (bVar12) {
    uVar6 = uVar5 << 0xb | uVar8 >> 0x15 | 0x80000000;
  }
  uVar9 = (uint)((ulonglong)uVar6 * (ulonglong)uVar1 * 0x10000 >> 0x20);
  uVar5 = 0xc0000000 - (int)((ulonglong)uVar9 * (ulonglong)uVar1 * 0x10000 >> 0x20);
  uVar7 = (int)((ulonglong)uVar5 * (ulonglong)uVar1 * 0x10000 >> 0x20) << 1;
  uVar5 = (int)((ulonglong)uVar7 *
                (ulonglong)
                (0xc0000000 -
                (int)((ulonglong)(uint)((int)((ulonglong)uVar9 * (ulonglong)uVar5 >> 0x20) << 1) *
                      (ulonglong)uVar7 >> 0x20)) >> 0x20) << 1;
  uVar7 = uVar8 << 10;
  if (bVar12) {
    uVar7 = uVar8 << 0xb;
  }
  uVar2 = (ulonglong)uVar5 * (ulonglong)uVar6 + ((ulonglong)uVar5 * (ulonglong)uVar7 >> 0x20);
  uVar8 = (uint)(uVar2 >> 0x20);
  lVar3 = (ulonglong)uVar8 * (ulonglong)uVar5 + ((uVar2 & 0xffffffff) * (ulonglong)uVar5 >> 0x20);
  iVar10 = (int)lVar3;
  uVar6 = -iVar10;
  uVar5 = (-(uint)(iVar10 != 0) - (int)((ulonglong)lVar3 >> 0x20)) + 0xc0000000;
  lVar4 = (ulonglong)uVar8 * (ulonglong)uVar6 + ((uVar2 & 0xffffffff) * (ulonglong)uVar6 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar3 = (uVar2 & 0xffffffff) * (ulonglong)uVar5;
  uVar6 = (uint)((ulonglong)lVar3 >> 0x20);
  bVar12 = CARRY4((uint)lVar3,(uint)lVar4);
  lVar3 = (ulonglong)uVar8 * (ulonglong)uVar5 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar6) || CARRY4(uVar9 + uVar6,(uint)bVar12),uVar9 + uVar6 + bVar12)
  ;
  uVar6 = (uint)lVar3;
  uVar5 = (int)((ulonglong)lVar3 >> 0x20) - (uint)(uVar6 < 2);
  uVar11 = uVar6 - 2 >> 9 | uVar5 * 0x800000;
  uVar8 = uVar5 >> 9;
  uVar6 = (uint)((ulonglong)uVar11 * (ulonglong)uVar11);
  uVar9 = uVar6 + uVar11;
  uVar6 = uVar11 * uVar8 + uVar11 * uVar8 + (int)((ulonglong)uVar11 * (ulonglong)uVar11 >> 0x20) +
          uVar7 * -0x400 + (uVar5 >> 9) + (uint)CARRY4(uVar6,uVar11);
  uVar5 = uVar11 + uVar9;
  uVar7 = uVar8 + uVar6 + CARRY4(uVar11,uVar9) + (uint)(0xfffffffe < uVar5);
  if (uVar5 != 0xffffffff || uVar7 != 0) {
    uVar6 = (uVar6 ^ uVar7) & 0x80000000 | 0x100000;
  }
  return uVar6;
}

