
ulonglong FUN_18000e570(ulonglong param_1)

{
  float fVar1;
  longlong lVar2;
  uint uVar3;
  float fVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double local_18;
  
  fVar4 = (float)param_1;
  fVar1 = ABS(fVar4);
  if ((uint)fVar1 < 0x3f490fdb) {
    if ((uint)fVar1 >> 0x17 < 0x73) {
      return param_1;
    }
    local_18 = (double)fVar4;
    dVar5 = local_18 * local_18;
    dVar7 = dVar5 * 2.718311493989822e-06 + -0.00019839334836096632;
    dVar6 = dVar5 * local_18 * dVar5 * dVar5;
    local_18 = dVar5 * local_18 * (dVar5 * 0.008333329385889463 + -0.16666666641626524) + local_18;
  }
  else if ((uint)fVar1 < 0x407b53d2) {
    if ((uint)fVar1 < 0x4016cbe4) {
      if ((int)fVar4 < 0) {
        local_18 = (double)fVar4 + 1.5707963267948966;
        goto LAB_18000e7c4;
      }
      local_18 = -1.5707963267948966;
LAB_18000e828:
      local_18 = (double)fVar4 + local_18;
LAB_18000e82c:
      local_18 = local_18 * local_18;
      local_18 = local_18 * -0.499999997251031 + 1.0 + local_18 * local_18 * 0.04166662332373906 +
                 local_18 * local_18 * local_18 *
                 (local_18 * 2.439044879627741e-05 + -0.001388676377460993);
      goto LAB_18000e77c;
    }
    lVar2 = 8;
    if (0x7fffffff < (uint)fVar4) {
      lVar2 = 0;
    }
    local_18 = *(double *)((longlong)&DAT_1800256f8 + lVar2) + (double)fVar4;
LAB_18000e6b0:
    dVar5 = local_18 * local_18;
    dVar7 = dVar5 * 2.718311493989822e-06 + -0.00019839334836096632;
    dVar6 = -(local_18 * dVar5) * dVar5 * dVar5;
    local_18 = -(local_18 * dVar5) * (dVar5 * 0.008333329385889463 + -0.16666666641626524) -
               local_18;
  }
  else {
    if (0x40e231d5 < (uint)fVar1) {
      if (0xfe < (uint)fVar1 >> 0x17) {
        return (ulonglong)(uint)(fVar4 - fVar4);
      }
      uVar3 = FUN_180007ff0(fVar4,&local_18);
      uVar3 = uVar3 & 3;
      if (1 < uVar3) {
        if (uVar3 != 2) goto LAB_18000e7c4;
        goto LAB_18000e6b0;
      }
      if (uVar3 == 0) goto LAB_18000e72c;
      goto LAB_18000e82c;
    }
    if ((uint)fVar1 < 0x40afede0) {
      if (-1 < (int)fVar4) {
        local_18 = (double)fVar4 + -4.71238898038469;
LAB_18000e7c4:
        local_18 = local_18 * local_18;
        return (ulonglong)
               (uint)-(float)(local_18 * -0.499999997251031 + 1.0 +
                              local_18 * local_18 * 0.04166662332373906 +
                             local_18 * local_18 * local_18 *
                             (local_18 * 2.439044879627741e-05 + -0.001388676377460993));
      }
      local_18 = 4.71238898038469;
      goto LAB_18000e828;
    }
    lVar2 = 8;
    if (0x7fffffff < (uint)fVar4) {
      lVar2 = 0;
    }
    local_18 = *(double *)((longlong)&DAT_1800256d8 + lVar2) + (double)fVar4;
LAB_18000e72c:
    dVar5 = local_18 * local_18;
    dVar7 = dVar5 * 2.718311493989822e-06 + -0.00019839334836096632;
    dVar6 = local_18 * dVar5 * dVar5 * dVar5;
    local_18 = local_18 + local_18 * dVar5 * (dVar5 * 0.008333329385889463 + -0.16666666641626524);
  }
  local_18 = dVar6 * dVar7 + local_18;
LAB_18000e77c:
  return (ulonglong)(uint)(float)local_18;
}

