
ulonglong FUN_180007734(ulonglong param_1)

{
  float fVar1;
  uint uVar2;
  longlong lVar3;
  undefined8 *puVar4;
  float fVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  double local_18;
  
  fVar5 = (float)param_1;
  fVar1 = ABS(fVar5);
  if ((uint)fVar1 < 0x3f490fdb) {
    if ((uint)fVar1 >> 0x17 < 0x73) {
      return param_1;
    }
    dVar6 = (double)fVar5;
    dVar7 = dVar6 * dVar6;
    dVar8 = dVar7 * dVar6 * dVar7 * dVar7;
    dVar9 = dVar7 * 0.024528318116654728 + 0.05338123784456704 +
            dVar7 * dVar7 * (dVar7 * 0.009465647849436732 + 0.002974357433599673);
    dVar6 = dVar7 * dVar6 * (dVar7 * 0.13339200271297674 + 0.3333313950307914) + dVar6;
LAB_1800079ac:
    dVar6 = dVar6 + dVar8 * dVar9;
  }
  else {
    if ((uint)fVar1 < 0x407b53d2) {
      if (0x4016cbe3 < (uint)fVar1) {
        puVar4 = &DAT_1800253e0;
LAB_180007938:
        lVar3 = 8;
        if (0x7fffffff < (uint)fVar5) {
          lVar3 = 0;
        }
        dVar6 = *(double *)((longlong)puVar4 + lVar3) + (double)fVar5;
        dVar7 = dVar6 * dVar6;
        dVar8 = dVar6 * dVar7 * dVar7 * dVar7;
        dVar9 = dVar7 * 0.024528318116654728 + 0.05338123784456704 +
                dVar7 * dVar7 * (dVar7 * 0.009465647849436732 + 0.002974357433599673);
        dVar6 = dVar6 + dVar6 * dVar7 * (dVar7 * 0.13339200271297674 + 0.3333313950307914);
        goto LAB_1800079ac;
      }
      puVar4 = &DAT_1800253f0;
    }
    else {
      if (0x40e231d5 < (uint)fVar1) {
        if (0xfe < (uint)fVar1 >> 0x17) {
          return (ulonglong)(uint)(fVar5 - fVar5);
        }
        uVar2 = FUN_180007ff0(fVar5,&local_18);
        dVar6 = local_18 * local_18;
        dVar6 = local_18 + local_18 * dVar6 * (dVar6 * 0.13339200271297674 + 0.3333313950307914) +
                local_18 * dVar6 * dVar6 * dVar6 *
                (dVar6 * 0.024528318116654728 + 0.05338123784456704 +
                dVar6 * dVar6 * (dVar6 * 0.009465647849436732 + 0.002974357433599673));
        if ((uVar2 & 1) != 0) {
          dVar6 = -1.0 / dVar6;
        }
        goto LAB_1800079b4;
      }
      if (0x40afeddf < (uint)fVar1) {
        puVar4 = &DAT_1800253c0;
        goto LAB_180007938;
      }
      puVar4 = &DAT_1800253d0;
    }
    lVar3 = 8;
    if (0x7fffffff < (uint)fVar5) {
      lVar3 = 0;
    }
    dVar6 = *(double *)((longlong)puVar4 + lVar3) + (double)fVar5;
    dVar7 = dVar6 * dVar6;
    dVar6 = -1.0 / (dVar6 + dVar6 * dVar7 * (dVar7 * 0.13339200271297674 + 0.3333313950307914) +
                   dVar6 * dVar7 * dVar7 * dVar7 *
                   (dVar7 * 0.024528318116654728 + 0.05338123784456704 +
                   dVar7 * dVar7 * (dVar7 * 0.009465647849436732 + 0.002974357433599673)));
  }
LAB_1800079b4:
  return (ulonglong)(uint)(float)dVar6;
}

