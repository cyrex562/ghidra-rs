
float FUN_140017580(float param_1)

{
  float fVar1;
  uint uVar2;
  float fVar3;
  double dVar4;
  double local_18 [2];
  
  fVar3 = ABS(param_1);
  if ((uint)fVar3 < 0x3f490fdb) {
    if ((uint)fVar3 < 0x39800000) {
      return 1.0;
    }
    local_18[0] = (double)param_1;
    goto switchD_14001772b_caseD_0;
  }
  if ((uint)fVar3 < 0x407b53d2) {
    if (0x4016cbe3 < (uint)fVar3) {
      local_18[0] = (double)param_1 +
                    *(double *)(&DAT_14002c620 + (ulonglong)(~(uint)param_1 >> 0x1f) * 8);
switchD_14001772b_caseD_2:
      local_18[0] = local_18[0] * local_18[0];
      return -(float)(local_18[0] * local_18[0] * local_18[0] *
                      (local_18[0] * 2.439044879627741e-05 + -0.001388676377460993) +
                     local_18[0] * local_18[0] * 0.04166662332373906 +
                     local_18[0] * -0.499999997251031 + 1.0);
    }
    if (-1 < (int)param_1) {
      fVar3 = 1.5707964;
LAB_1400177ef:
      fVar3 = fVar3 - param_1;
      fVar1 = fVar3 * fVar3;
      return fVar3 * fVar1 * (fVar1 * 0.008333329 + -0.16666667) + fVar3 +
             fVar1 * fVar1 * fVar3 * fVar1 * (fVar1 * 2.7183114e-06 + -0.00019839335);
    }
    local_18[0] = (double)param_1 + 1.5707963267948966;
switchD_14001772b_caseD_3:
    dVar4 = local_18[0] * local_18[0];
    return (float)(local_18[0] * dVar4 * (dVar4 * 0.008333329385889463 + -0.16666666641626524) +
                   local_18[0] +
                  dVar4 * dVar4 * local_18[0] * dVar4 *
                  (dVar4 * 2.718311493989822e-06 + -0.00019839334836096632));
  }
  if ((uint)fVar3 < 0x40e231d6) {
    if ((uint)fVar3 < 0x40afede0) {
      if ((int)param_1 < 0) {
        fVar3 = -4.712389;
        goto LAB_1400177ef;
      }
      local_18[0] = (double)param_1 + -4.71238898038469;
      goto switchD_14001772b_caseD_3;
    }
    local_18[0] = (double)param_1 +
                  *(double *)(&DAT_14002c608 + (ulonglong)(~(uint)param_1 >> 0x1f) * 8);
  }
  else {
    if (0x7f7fffff < (uint)fVar3) {
      return param_1 - param_1;
    }
    uVar2 = FUN_140008940(param_1,local_18);
    switch(uVar2 & 3) {
    case 1:
      dVar4 = local_18[0] * local_18[0];
      return (float)((-local_18[0] * dVar4 * (dVar4 * 0.008333329385889463 + -0.16666666641626524) -
                     local_18[0]) +
                    dVar4 * dVar4 * -local_18[0] * dVar4 *
                    (dVar4 * 2.718311493989822e-06 + -0.00019839334836096632));
    case 2:
      goto switchD_14001772b_caseD_2;
    case 3:
      goto switchD_14001772b_caseD_3;
    }
  }
switchD_14001772b_caseD_0:
  local_18[0] = local_18[0] * local_18[0];
  return (float)(local_18[0] * local_18[0] * local_18[0] *
                 (local_18[0] * 2.439044879627741e-05 + -0.001388676377460993) +
                local_18[0] * local_18[0] * 0.04166662332373906 +
                local_18[0] * -0.499999997251031 + 1.0);
}

