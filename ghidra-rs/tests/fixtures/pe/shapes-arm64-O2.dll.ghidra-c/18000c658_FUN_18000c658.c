
void FUN_18000c658(float param_1,float *param_2)

{
  longlong lVar1;
  float fVar2;
  uint uVar3;
  float fVar4;
  float fVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  double local_8;
  
  fVar4 = ABS(param_1);
  if ((uint)fVar4 < 0x3f490fdb) {
    if ((uint)fVar4 >> 0x17 < 0x73) {
      *param_2 = param_1;
      param_2[1] = 1.0;
      return;
    }
    dVar7 = (double)param_1;
    dVar6 = dVar7 * dVar7;
    dVar8 = dVar6 * dVar6;
    dVar7 = dVar7 * dVar6 * dVar8 * (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
            dVar7 * dVar6 * (dVar6 * 0.008333329385889463 + -0.16666666641626524) + dVar7;
    dVar6 = dVar6 * dVar8 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993) +
            dVar8 * 0.04166662332373906 + dVar6 * -0.499999997251031 + 1.0;
LAB_18000c7f0:
    *(ulonglong *)param_2 = CONCAT44((float)dVar6,(float)dVar7);
    return;
  }
  if ((uint)fVar4 < 0x407b53d2) {
    if (0x4016cbe3 < (uint)fVar4) {
      lVar1 = 8;
      if (0x7fffffff < (uint)param_1) {
        lVar1 = 0;
      }
      dVar7 = *(double *)((longlong)&DAT_1800255d0 + lVar1) + (double)param_1;
      dVar6 = dVar7 * dVar7;
      dVar8 = dVar6 * dVar6;
      *(ulonglong *)param_2 =
           CONCAT44(-(float)(dVar6 * dVar8 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993)
                            + dVar6 * -0.499999997251031 + 1.0 + dVar8 * 0.04166662332373906),
                    -(float)(dVar7 * dVar6 * dVar8 *
                             (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
                            dVar7 + dVar7 * dVar6 *
                                    (dVar6 * 0.008333329385889463 + -0.16666666641626524)));
      return;
    }
    if (-1 < (int)param_1) {
      dVar6 = 1.5707963267948966 - (double)param_1;
      dVar8 = dVar6 * dVar6;
      dVar9 = dVar8 * dVar8;
      dVar7 = dVar8 * -0.499999997251031 + 1.0 + dVar9 * 0.04166662332373906 +
              dVar9 * dVar8 * (dVar8 * 2.439044879627741e-05 + -0.001388676377460993);
      dVar6 = dVar6 + dVar6 * dVar8 * (dVar8 * 0.008333329385889463 + -0.16666666641626524) +
              dVar6 * dVar8 * dVar9 * (dVar8 * 2.718311493989822e-06 + -0.00019839334836096632);
      goto LAB_18000c7f0;
    }
    fVar4 = 1.5707964;
  }
  else {
    if (0x40e231d5 < (uint)fVar4) {
      if (0xfe < (uint)fVar4 >> 0x17) {
        *param_2 = param_1 - param_1;
        param_2[1] = param_1 - param_1;
        return;
      }
      uVar3 = FUN_180007ff0(param_1,&local_8);
      dVar7 = local_8 * local_8;
      dVar6 = dVar7 * dVar7;
      uVar3 = uVar3 & 3;
      fVar4 = (float)(local_8 * dVar7 * dVar6 *
                      (dVar7 * 2.718311493989822e-06 + -0.00019839334836096632) +
                     local_8 + local_8 * dVar7 *
                               (dVar7 * 0.008333329385889463 + -0.16666666641626524));
      fVar5 = (float)(dVar7 * dVar6 * (dVar7 * 2.439044879627741e-05 + -0.001388676377460993) +
                     dVar7 * -0.499999997251031 + 1.0 + dVar6 * 0.04166662332373906);
      if (uVar3 < 2) {
        if (uVar3 == 0) {
          *(ulonglong *)param_2 = CONCAT44(fVar5,fVar4);
          return;
        }
        *param_2 = fVar5;
        param_2[1] = -fVar4;
        return;
      }
      if (uVar3 == 2) {
        *(ulonglong *)param_2 = CONCAT44(-fVar5,-fVar4);
        return;
      }
      *param_2 = -fVar5;
      param_2[1] = fVar4;
      return;
    }
    if (0x40afeddf < (uint)fVar4) {
      lVar1 = 8;
      if (0x7fffffff < (uint)param_1) {
        lVar1 = 0;
      }
      dVar7 = *(double *)((longlong)&DAT_180025590 + lVar1) + (double)param_1;
      dVar6 = dVar7 * dVar7;
      dVar8 = dVar6 * dVar6;
      dVar7 = dVar7 * dVar6 * dVar8 * (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
              dVar7 + dVar7 * dVar6 * (dVar6 * 0.008333329385889463 + -0.16666666641626524);
      dVar6 = dVar6 * dVar8 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993) +
              dVar6 * -0.499999997251031 + 1.0 + dVar8 * 0.04166662332373906;
      goto LAB_18000c7f0;
    }
    if ((int)param_1 < 0) {
      dVar7 = (double)param_1 + 4.71238898038469;
      dVar6 = dVar7 * dVar7;
      dVar8 = dVar6 * dVar6;
      fVar5 = (float)(dVar6 * -0.499999997251031 + 1.0 + dVar8 * 0.04166662332373906 +
                     dVar6 * dVar8 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993));
      fVar4 = -(float)(dVar7 * dVar6 * dVar8 *
                       (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
                      dVar7 + dVar7 * dVar6 * (dVar6 * 0.008333329385889463 + -0.16666666641626524))
      ;
      goto LAB_18000cbdc;
    }
    fVar4 = -4.712389;
  }
  fVar4 = param_1 + fVar4;
  fVar5 = fVar4 * fVar4;
  fVar2 = fVar5 * fVar5;
  fVar4 = fVar4 * fVar5 * fVar2 * (fVar5 * 2.7183114e-06 + -0.00019839335) +
          fVar4 + fVar4 * fVar5 * (fVar5 * 0.008333329 + -0.16666667);
  fVar5 = -(fVar5 * -0.5 + 1.0 + fVar2 * 0.041666623 +
           fVar5 * fVar2 * (fVar5 * 2.4390449e-05 + -0.0013886763));
LAB_18000cbdc:
  *param_2 = fVar5;
  param_2[1] = fVar4;
  return;
}

