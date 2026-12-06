
void FUN_14000e520(float *param_1,float param_2)

{
  uint uVar1;
  float fVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  float fVar6;
  double dVar7;
  double dVar8;
  double local_38 [5];
  
  fVar2 = ABS(param_2);
  if ((uint)fVar2 < 0x3f490fdb) {
    if ((uint)fVar2 < 0x39800000) {
      *param_1 = param_2;
      param_1[1] = 1.0;
      return;
    }
    dVar4 = (double)param_2;
    dVar8 = dVar4 * dVar4;
    dVar3 = dVar8 * dVar8;
    dVar5 = dVar4 + (dVar8 * 0.008333329385889463 + -0.16666666641626524) * dVar4 * dVar8;
    dVar7 = dVar8 * -0.499999997251031 + 1.0 + dVar3 * 0.04166662332373906;
    dVar4 = dVar3 * dVar4 * dVar8 * (dVar8 * 2.718311493989822e-06 + -0.00019839334836096632);
    dVar3 = dVar3 * dVar8 * (dVar8 * 2.439044879627741e-05 + -0.001388676377460993);
LAB_14000e6ab:
    *(ulonglong *)param_1 = CONCAT44((float)(dVar3 + dVar7),(float)(dVar4 + dVar5));
    return;
  }
  if ((uint)fVar2 < 0x407b53d2) {
    dVar4 = (double)param_2;
    if (0x4016cbe3 < (uint)fVar2) {
      dVar4 = dVar4 + *(double *)(&DAT_14002c478 + (ulonglong)(~(uint)param_2 >> 0x1f) * 8);
      dVar5 = dVar4 * dVar4;
      dVar3 = dVar5 * dVar5;
      *(ulonglong *)param_1 =
           CONCAT44((float)(dVar3 * dVar5 * (dVar5 * 2.439044879627741e-05 + -0.001388676377460993)
                           + dVar5 * -0.499999997251031 + 1.0 + dVar3 * 0.04166662332373906),
                    (float)(dVar3 * dVar4 * dVar5 *
                            (dVar5 * 2.718311493989822e-06 + -0.00019839334836096632) +
                           dVar4 + (dVar5 * 0.008333329385889463 + -0.16666666641626524) *
                                   dVar4 * dVar5)) ^ 0x8000000080000000;
      return;
    }
    if (-1 < (int)param_2) {
      dVar4 = 1.5707963267948966 - dVar4;
      dVar3 = dVar4 * dVar4;
      dVar5 = dVar3 * dVar3;
      *(ulonglong *)param_1 =
           CONCAT44((float)(dVar5 * dVar4 * dVar3 *
                            (dVar3 * 2.718311493989822e-06 + -0.00019839334836096632) +
                           dVar4 + (dVar3 * 0.008333329385889463 + -0.16666666641626524) *
                                   dVar4 * dVar3),
                    (float)(dVar3 * dVar5 * (dVar3 * 2.439044879627741e-05 + -0.001388676377460993)
                           + dVar3 * -0.499999997251031 + 1.0 + dVar5 * 0.04166662332373906));
      return;
    }
    dVar4 = dVar4 + 1.5707963267948966;
  }
  else {
    if (0x40e231d5 < (uint)fVar2) {
      if (0x7f7fffff < (uint)fVar2) {
        *param_1 = param_2 - param_2;
        param_1[1] = param_2 - param_2;
        return;
      }
      uVar1 = FUN_140009c60(param_2,local_38);
      dVar3 = local_38[0] * local_38[0];
      dVar4 = dVar3 * dVar3;
      fVar2 = (float)(dVar4 * local_38[0] * dVar3 *
                      (dVar3 * 2.718311493989822e-06 + -0.00019839334836096632) +
                     local_38[0] +
                     (dVar3 * 0.008333329385889463 + -0.16666666641626524) * local_38[0] * dVar3);
      fVar6 = (float)(dVar4 * dVar3 * (dVar3 * 2.439044879627741e-05 + -0.001388676377460993) +
                     dVar3 * -0.499999997251031 + 1.0 + dVar4 * 0.04166662332373906);
      switch(uVar1 & 3) {
      case 0:
        *param_1 = fVar2;
        param_1[1] = fVar6;
        return;
      case 1:
        *param_1 = fVar6;
        fVar2 = -fVar2;
        break;
      case 2:
        *(ulonglong *)param_1 = CONCAT44(-fVar6,-fVar2);
        return;
      case 3:
        *param_1 = -fVar6;
      }
      param_1[1] = fVar2;
      return;
    }
    dVar4 = (double)param_2;
    if (0x40afeddf < (uint)fVar2) {
      dVar4 = dVar4 + *(double *)(&DAT_14002c430 + (ulonglong)(~(uint)param_2 >> 0x1f) * 8);
      dVar8 = dVar4 * dVar4;
      dVar3 = dVar8 * dVar8;
      dVar5 = dVar4 + (dVar8 * 0.008333329385889463 + -0.16666666641626524) * dVar4 * dVar8;
      dVar7 = dVar8 * -0.499999997251031 + 1.0 + dVar3 * 0.04166662332373906;
      dVar4 = dVar3 * dVar4 * dVar8 * (dVar8 * 2.718311493989822e-06 + -0.00019839334836096632);
      dVar3 = dVar3 * dVar8 * (dVar8 * 2.439044879627741e-05 + -0.001388676377460993);
      goto LAB_14000e6ab;
    }
    if ((int)param_2 < 0) {
      dVar4 = dVar4 + 4.71238898038469;
      dVar3 = dVar4 * dVar4;
      dVar5 = dVar3 * dVar3;
      *param_1 = (float)(dVar3 * dVar5 * (dVar3 * 2.439044879627741e-05 + -0.001388676377460993) +
                        dVar5 * 0.04166662332373906 + dVar3 * -0.499999997251031 + 1.0);
      param_1[1] = -(float)(dVar4 * dVar3 * dVar5 *
                            (dVar3 * 2.718311493989822e-06 + -0.00019839334836096632) +
                           (dVar3 * 0.008333329385889463 + -0.16666666641626524) * dVar4 * dVar3 +
                           dVar4);
      return;
    }
    dVar4 = dVar4 + -4.71238898038469;
  }
  dVar3 = dVar4 * dVar4;
  dVar5 = dVar3 * dVar3;
  *param_1 = -(float)(dVar3 * dVar5 * (dVar3 * 2.439044879627741e-05 + -0.001388676377460993) +
                     dVar5 * 0.04166662332373906 + dVar3 * -0.499999997251031 + 1.0);
  param_1[1] = (float)(dVar4 * dVar3 * dVar5 *
                       (dVar3 * 2.718311493989822e-06 + -0.00019839334836096632) +
                      (dVar3 * 0.008333329385889463 + -0.16666666641626524) * dVar4 * dVar3 + dVar4)
  ;
  return;
}

