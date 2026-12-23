
float sin_f32(float param_1)

{
  float fVar1;
  longlong lVar2;
  uint uVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double local_18;
  
  fVar1 = ABS(param_1);
  if ((uint)fVar1 < 0x3f490fdb) {
    if ((uint)fVar1 >> 0x17 < 0x73) {
      return param_1;
    }
    local_18 = (double)param_1;
    dVar4 = local_18 * local_18;
    dVar6 = dVar4 * 2.718311493989822e-06 + -0.00019839334836096632;
    dVar5 = dVar4 * local_18 * dVar4 * dVar4;
    local_18 = dVar4 * local_18 * (dVar4 * 0.008333329385889463 + -0.16666666641626524) + local_18;
  }
  else if ((uint)fVar1 < 0x407b53d2) {
    if ((uint)fVar1 < 0x4016cbe4) {
      if ((int)param_1 < 0) {
        local_18 = (double)param_1 + 1.5707963267948966;
        goto LAB_14000e9d4;
      }
      local_18 = -1.5707963267948966;
LAB_14000ea38:
      local_18 = (double)param_1 + local_18;
LAB_14000ea3c:
      local_18 = local_18 * local_18;
      local_18 = local_18 * -0.499999997251031 + 1.0 + local_18 * local_18 * 0.04166662332373906 +
                 local_18 * local_18 * local_18 *
                 (local_18 * 2.439044879627741e-05 + -0.001388676377460993);
      goto LAB_14000e98c;
    }
    lVar2 = 8;
    if (0x7fffffff < (uint)param_1) {
      lVar2 = 0;
    }
    local_18 = *(double *)((longlong)&DAT_140025868 + lVar2) + (double)param_1;
LAB_14000e8c0:
    dVar4 = local_18 * local_18;
    dVar6 = dVar4 * 2.718311493989822e-06 + -0.00019839334836096632;
    dVar5 = -(local_18 * dVar4) * dVar4 * dVar4;
    local_18 = -(local_18 * dVar4) * (dVar4 * 0.008333329385889463 + -0.16666666641626524) -
               local_18;
  }
  else {
    if (0x40e231d5 < (uint)fVar1) {
      if (0xfe < (uint)fVar1 >> 0x17) {
        return param_1 - param_1;
      }
      uVar3 = rem_pio2f(param_1,&local_18);
      uVar3 = uVar3 & 3;
      if (1 < uVar3) {
        if (uVar3 != 2) goto LAB_14000e9d4;
        goto LAB_14000e8c0;
      }
      if (uVar3 == 0) goto LAB_14000e93c;
      goto LAB_14000ea3c;
    }
    if ((uint)fVar1 < 0x40afede0) {
      if (-1 < (int)param_1) {
        local_18 = (double)param_1 + -4.71238898038469;
LAB_14000e9d4:
        local_18 = local_18 * local_18;
        return -(float)(local_18 * -0.499999997251031 + 1.0 +
                        local_18 * local_18 * 0.04166662332373906 +
                       local_18 * local_18 * local_18 *
                       (local_18 * 2.439044879627741e-05 + -0.001388676377460993));
      }
      local_18 = 4.71238898038469;
      goto LAB_14000ea38;
    }
    lVar2 = 8;
    if (0x7fffffff < (uint)param_1) {
      lVar2 = 0;
    }
    local_18 = *(double *)((longlong)&DAT_140025848 + lVar2) + (double)param_1;
LAB_14000e93c:
    dVar4 = local_18 * local_18;
    dVar6 = dVar4 * 2.718311493989822e-06 + -0.00019839334836096632;
    dVar5 = local_18 * dVar4 * dVar4 * dVar4;
    local_18 = local_18 + local_18 * dVar4 * (dVar4 * 0.008333329385889463 + -0.16666666641626524);
  }
  local_18 = dVar5 * dVar6 + local_18;
LAB_14000e98c:
  return (float)local_18;
}

