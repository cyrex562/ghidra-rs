
float FUN_140008ee0(float param_1)

{
  uint uVar1;
  ulonglong uVar2;
  float fVar3;
  undefined *puVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  double local_18 [2];
  
  fVar3 = ABS(param_1);
  if ((uint)fVar3 < 0x3f490fdb) {
    if ((uint)fVar3 < 0x39800000) {
      if ((uint)fVar3 < 0x800000) {
        return param_1;
      }
      return param_1;
    }
    dVar6 = (double)param_1;
    dVar5 = dVar6 * dVar6;
    dVar7 = dVar5 * dVar5;
    dVar8 = dVar5 * dVar6;
  }
  else {
    if ((uint)fVar3 < 0x407b53d2) {
      uVar2 = (ulonglong)(~(uint)param_1 >> 0x1f);
      if ((uint)fVar3 < 0x4016cbe4) {
        puVar4 = &DAT_14002a6b8;
LAB_140008fbf:
        dVar6 = (double)param_1 + *(double *)(puVar4 + uVar2 * 8);
        dVar5 = dVar6 * dVar6;
        return (float)(-1.0 / (((dVar5 * 0.009465647849436732 + 0.002974357433599673) *
                                dVar5 * dVar5 + dVar5 * 0.024528318116654728 + 0.05338123784456704)
                               * dVar6 * dVar5 * dVar5 * dVar5 +
                              (dVar5 * 0.13339200271297674 + 0.3333313950307914) * dVar6 * dVar5 +
                              dVar6));
      }
      puVar4 = &DAT_14002a6a8;
    }
    else {
      if (0x40e231d5 < (uint)fVar3) {
        if (0x7f7fffff < (uint)fVar3) {
          return param_1 - param_1;
        }
        uVar1 = FUN_1400096d0(param_1,local_18);
        dVar6 = local_18[0] * local_18[0];
        dVar6 = ((dVar6 * 0.009465647849436732 + 0.002974357433599673) * dVar6 * dVar6 +
                dVar6 * 0.024528318116654728 + 0.05338123784456704) *
                local_18[0] * dVar6 * dVar6 * dVar6 +
                (dVar6 * 0.13339200271297674 + 0.3333313950307914) * local_18[0] * dVar6 +
                local_18[0];
        if ((uVar1 & 1) != 0) {
          return (float)(-1.0 / dVar6);
        }
        goto LAB_1400090e7;
      }
      uVar2 = (ulonglong)(~(uint)param_1 >> 0x1f);
      if ((uint)fVar3 < 0x40afede0) {
        puVar4 = &DAT_14002a698;
        goto LAB_140008fbf;
      }
      puVar4 = &DAT_14002a688;
    }
    dVar6 = (double)param_1 + *(double *)(puVar4 + uVar2 * 8);
    dVar5 = dVar6 * dVar6;
    dVar8 = dVar6 * dVar5;
    dVar7 = dVar5 * dVar5;
  }
  dVar6 = ((dVar5 * 0.009465647849436732 + 0.002974357433599673) * dVar7 +
          dVar5 * 0.024528318116654728 + 0.05338123784456704) * dVar8 * dVar7 +
          (dVar5 * 0.13339200271297674 + 0.3333313950307914) * dVar8 + dVar6;
LAB_1400090e7:
  return (float)dVar6;
}

