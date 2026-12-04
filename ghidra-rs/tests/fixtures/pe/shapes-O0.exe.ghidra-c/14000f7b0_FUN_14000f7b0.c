
float FUN_14000f7b0(float param_1)

{
  uint uVar1;
  float fVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double local_18 [2];
  
  fVar2 = ABS(param_1);
  if ((uint)fVar2 < 0x3f490fdb) {
    if ((uint)fVar2 < 0x39800000) {
      if ((uint)fVar2 < 0x800000) {
        return param_1;
      }
      return param_1;
    }
    local_18[0] = (double)param_1;
    dVar3 = local_18[0] * local_18[0];
    dVar4 = dVar3 * dVar3;
    dVar5 = dVar3 * local_18[0];
  }
  else {
    if ((uint)fVar2 < 0x407b53d2) {
      local_18[0] = (double)param_1;
      if (0x4016cbe3 < (uint)fVar2) {
        local_18[0] = local_18[0] +
                      *(double *)(&DAT_14002b530 + (ulonglong)(~(uint)param_1 >> 0x1f) * 8);
switchD_14000f99f_caseD_2:
        dVar3 = local_18[0] * local_18[0];
        return (float)((-local_18[0] * dVar3 * (dVar3 * 0.008333329385889463 + -0.16666666641626524)
                       - local_18[0]) +
                      dVar3 * dVar3 * -local_18[0] * dVar3 *
                      (dVar3 * 2.718311493989822e-06 + -0.00019839334836096632));
      }
      if ((int)param_1 < 0) {
        local_18[0] = local_18[0] + 1.5707963267948966;
        goto switchD_14000f99f_caseD_3;
      }
      local_18[0] = local_18[0] + -1.5707963267948966;
switchD_14000f99f_caseD_1:
      local_18[0] = local_18[0] * local_18[0];
      return (float)(local_18[0] * local_18[0] * local_18[0] *
                     (local_18[0] * 2.439044879627741e-05 + -0.001388676377460993) +
                    local_18[0] * local_18[0] * 0.04166662332373906 +
                    local_18[0] * -0.499999997251031 + 1.0);
    }
    if ((uint)fVar2 < 0x40e231d6) {
      local_18[0] = (double)param_1;
      if ((uint)fVar2 < 0x40afede0) {
        if (-1 < (int)param_1) {
          local_18[0] = local_18[0] + -4.71238898038469;
          goto switchD_14000f99f_caseD_3;
        }
        local_18[0] = local_18[0] + 4.71238898038469;
        goto switchD_14000f99f_caseD_1;
      }
      local_18[0] = local_18[0] +
                    *(double *)(&DAT_14002b510 + (ulonglong)(~(uint)param_1 >> 0x1f) * 8);
    }
    else {
      if (0x7f7fffff < (uint)fVar2) {
        return param_1 - param_1;
      }
      uVar1 = FUN_1400096d0(param_1,local_18);
      switch(uVar1 & 3) {
      case 1:
        goto switchD_14000f99f_caseD_1;
      case 2:
        goto switchD_14000f99f_caseD_2;
      case 3:
switchD_14000f99f_caseD_3:
        local_18[0] = local_18[0] * local_18[0];
        return -(float)(local_18[0] * local_18[0] * local_18[0] *
                        (local_18[0] * 2.439044879627741e-05 + -0.001388676377460993) +
                       local_18[0] * local_18[0] * 0.04166662332373906 +
                       local_18[0] * -0.499999997251031 + 1.0);
      }
    }
    dVar3 = local_18[0] * local_18[0];
    dVar5 = local_18[0] * dVar3;
    dVar4 = dVar3 * dVar3;
  }
  return (float)(dVar5 * (dVar3 * 0.008333329385889463 + -0.16666666641626524) + local_18[0] +
                dVar4 * dVar5 * (dVar3 * 2.718311493989822e-06 + -0.00019839334836096632));
}

