
float tan_f32(float param_1)

{
  float fVar1;
  uint uVar2;
  longlong lVar3;
  undefined8 *puVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  double local_18;
  
  fVar1 = ABS(param_1);
  if ((uint)fVar1 < 0x3f490fdb) {
    if ((uint)fVar1 >> 0x17 < 0x73) {
      return param_1;
    }
    dVar5 = (double)param_1;
    dVar6 = dVar5 * dVar5;
    dVar7 = dVar6 * dVar5 * dVar6 * dVar6;
    dVar8 = dVar6 * 0.024528318116654728 + 0.05338123784456704 +
            dVar6 * dVar6 * (dVar6 * 0.009465647849436732 + 0.002974357433599673);
    dVar5 = dVar6 * dVar5 * (dVar6 * 0.13339200271297674 + 0.3333313950307914) + dVar5;
LAB_140007bbc:
    dVar5 = dVar5 + dVar7 * dVar8;
  }
  else {
    if ((uint)fVar1 < 0x407b53d2) {
      if (0x4016cbe3 < (uint)fVar1) {
        puVar4 = &DAT_140025550;
LAB_140007b48:
        lVar3 = 8;
        if (0x7fffffff < (uint)param_1) {
          lVar3 = 0;
        }
        dVar5 = *(double *)((longlong)puVar4 + lVar3) + (double)param_1;
        dVar6 = dVar5 * dVar5;
        dVar7 = dVar5 * dVar6 * dVar6 * dVar6;
        dVar8 = dVar6 * 0.024528318116654728 + 0.05338123784456704 +
                dVar6 * dVar6 * (dVar6 * 0.009465647849436732 + 0.002974357433599673);
        dVar5 = dVar5 + dVar5 * dVar6 * (dVar6 * 0.13339200271297674 + 0.3333313950307914);
        goto LAB_140007bbc;
      }
      puVar4 = &DAT_140025560;
    }
    else {
      if (0x40e231d5 < (uint)fVar1) {
        if (0xfe < (uint)fVar1 >> 0x17) {
          return param_1 - param_1;
        }
        uVar2 = rem_pio2f(param_1,&local_18);
        dVar5 = local_18 * local_18;
        dVar5 = local_18 + local_18 * dVar5 * (dVar5 * 0.13339200271297674 + 0.3333313950307914) +
                local_18 * dVar5 * dVar5 * dVar5 *
                (dVar5 * 0.024528318116654728 + 0.05338123784456704 +
                dVar5 * dVar5 * (dVar5 * 0.009465647849436732 + 0.002974357433599673));
        if ((uVar2 & 1) != 0) {
          dVar5 = -1.0 / dVar5;
        }
        goto LAB_140007bc4;
      }
      if (0x40afeddf < (uint)fVar1) {
        puVar4 = &DAT_140025530;
        goto LAB_140007b48;
      }
      puVar4 = &DAT_140025540;
    }
    lVar3 = 8;
    if (0x7fffffff < (uint)param_1) {
      lVar3 = 0;
    }
    dVar5 = *(double *)((longlong)puVar4 + lVar3) + (double)param_1;
    dVar6 = dVar5 * dVar5;
    dVar5 = -1.0 / (dVar5 + dVar5 * dVar6 * (dVar6 * 0.13339200271297674 + 0.3333313950307914) +
                   dVar5 * dVar6 * dVar6 * dVar6 *
                   (dVar6 * 0.024528318116654728 + 0.05338123784456704 +
                   dVar6 * dVar6 * (dVar6 * 0.009465647849436732 + 0.002974357433599673)));
  }
LAB_140007bc4:
  return (float)dVar5;
}

