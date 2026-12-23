
ulong sqlite3MemCompare(double *param_1,double *param_2,long param_3)

{
  ushort uVar1;
  ushort uVar2;
  ushort uVar3;
  bool bVar4;
  bool bVar5;
  bool bVar6;
  compiler_rt_comparef_Order cVar7;
  ulong uVar8;
  double dVar9;
  double dVar10;
  f128 fVar11;
  f128 fVar12;
  f64 fVar13;
  
  uVar1 = *(ushort *)(param_1 + 1);
  uVar2 = *(ushort *)(param_2 + 1);
  uVar3 = uVar2 | uVar1;
  if ((uVar3 & 1) != 0) {
    return (ulong)((uVar2 & 1) - (uVar1 & 1));
  }
  if ((uVar3 & 0x2c) == 0) {
    if ((uVar3 >> 1 & 1) != 0) {
      if ((uVar1 >> 1 & 1) == 0) {
        return 1;
      }
      if ((uVar2 >> 1 & 1) == 0) {
        return 0xffffffff;
      }
      if (param_3 != 0) {
        uVar8 = vdbeCompareMemString();
        return uVar8;
      }
    }
    uVar8 = sqlite3BlobCompare();
    return uVar8;
  }
  if ((uVar2 & uVar1 & 0x24) == 0) {
    if (((uVar2 & uVar1) >> 3 & 1) != 0) {
      dVar9 = *param_1;
      dVar10 = *param_2;
      bVar4 = NAN(dVar9) || NAN(dVar10);
      bVar6 = dVar9 == dVar10;
      bVar5 = false;
      if (dVar9 < dVar10) {
        return 0xffffffff;
      }
      goto LAB_0106d8e8;
    }
    if ((uVar1 & 0x24) == 0) {
      if ((uVar1 >> 3 & 1) != 0) {
        if ((uVar2 & 0x24) == 0) {
          return 0xffffffff;
        }
        fVar13 = (f64)*param_1;
        fVar11 = __floatditf((i64)*param_2);
        fVar12 = __extenddftf2(fVar13);
        cVar7 = __cmptf2(fVar11,fVar12);
        if (lt < cVar7) {
          cVar7 = __getf2(fVar11,fVar12);
          return (ulong)-(uint)(eq < cVar7);
        }
      }
      return 1;
    }
    if ((uVar2 >> 3 & 1) != 0) {
      fVar13 = (f64)*param_2;
      fVar11 = __floatditf((i64)*param_1);
      fVar12 = __extenddftf2(fVar13);
      cVar7 = __cmptf2(fVar11,fVar12);
      if (cVar7 < eq) {
        return 0xffffffff;
      }
      cVar7 = __getf2(fVar11,fVar12);
      bVar5 = cVar7 < eq;
      bVar6 = cVar7 == eq;
      bVar4 = false;
      goto LAB_0106d8e8;
    }
    if ((uVar2 & 0x24) == 0) {
      return 0xffffffff;
    }
  }
  dVar9 = *param_1;
  dVar10 = *param_2;
  bVar4 = SBORROW8((long)dVar9,(long)dVar10);
  bVar5 = (long)dVar9 - (long)dVar10 < 0;
  bVar6 = dVar9 == dVar10;
  if ((long)dVar9 < (long)dVar10) {
    return 0xffffffff;
  }
LAB_0106d8e8:
  return (ulong)(!bVar6 && bVar5 == bVar4);
}

