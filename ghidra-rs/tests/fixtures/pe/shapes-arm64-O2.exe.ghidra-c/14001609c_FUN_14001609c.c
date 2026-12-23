
float FUN_14001609c(float param_1)

{
  float fVar1;
  longlong lVar2;
  uint uVar3;
  double dVar4;
  double dVar5;
  double local_18;
  
  fVar1 = ABS(param_1);
  if ((uint)fVar1 < 0x3f490fdb) {
    if ((uint)fVar1 >> 0x17 < 0x73) {
      return 1.0;
    }
    local_18 = (double)param_1;
LAB_140016188:
    local_18 = local_18 * local_18;
    dVar5 = local_18 * local_18;
LAB_1400161b8:
    local_18 = local_18 * -0.499999997251031 + 1.0 + dVar5 * 0.04166662332373906 +
               local_18 * dVar5 * (local_18 * 2.439044879627741e-05 + -0.001388676377460993);
    goto LAB_140016398;
  }
  if ((uint)fVar1 < 0x407b53d2) {
    if (0x4016cbe3 < (uint)fVar1) {
      lVar2 = 8;
      if (0x7fffffff < (uint)param_1) {
        lVar2 = 0;
      }
      local_18 = *(double *)((longlong)&DAT_140025c68 + lVar2) + (double)param_1;
      local_18 = local_18 * local_18;
      dVar5 = local_18 * local_18;
LAB_140016158:
      return -(float)(local_18 * -0.499999997251031 + 1.0 + dVar5 * 0.04166662332373906 +
                     local_18 * dVar5 * (local_18 * 2.439044879627741e-05 + -0.001388676377460993));
    }
    if ((int)param_1 < 0) {
      local_18 = (double)param_1 + 1.5707963267948966;
    }
    else {
      local_18 = 1.5707963267948966;
LAB_140016344:
      local_18 = local_18 - (double)param_1;
    }
LAB_140016348:
    dVar5 = local_18 * local_18;
    dVar4 = local_18 * dVar5 * dVar5 * dVar5;
    local_18 = local_18 + local_18 * dVar5 * (dVar5 * 0.008333329385889463 + -0.16666666641626524);
  }
  else {
    if ((uint)fVar1 < 0x40e231d6) {
      if (0x40afeddf < (uint)fVar1) {
        lVar2 = 8;
        if (0x7fffffff < (uint)param_1) {
          lVar2 = 0;
        }
        local_18 = *(double *)((longlong)&DAT_140025c50 + lVar2) + (double)param_1;
        local_18 = local_18 * local_18;
        dVar5 = local_18 * local_18;
        goto LAB_1400161b8;
      }
      if ((int)param_1 < 0) {
        local_18 = -4.71238898038469;
        goto LAB_140016344;
      }
      local_18 = (double)param_1 + -4.71238898038469;
      goto LAB_140016348;
    }
    if (0xfe < (uint)fVar1 >> 0x17) {
      return param_1 - param_1;
    }
    uVar3 = FUN_140008200(param_1,&local_18);
    uVar3 = uVar3 & 3;
    if (1 < uVar3) {
      if (uVar3 == 2) {
        local_18 = local_18 * local_18;
        dVar5 = local_18 * local_18;
        goto LAB_140016158;
      }
      goto LAB_140016348;
    }
    if (uVar3 == 0) goto LAB_140016188;
    dVar5 = local_18 * local_18;
    dVar4 = -(local_18 * dVar5) * dVar5 * dVar5;
    local_18 = -(local_18 * dVar5) * (dVar5 * 0.008333329385889463 + -0.16666666641626524) -
               local_18;
  }
  local_18 = dVar4 * (dVar5 * 2.718311493989822e-06 + -0.00019839334836096632) + local_18;
LAB_140016398:
  return (float)local_18;
}

