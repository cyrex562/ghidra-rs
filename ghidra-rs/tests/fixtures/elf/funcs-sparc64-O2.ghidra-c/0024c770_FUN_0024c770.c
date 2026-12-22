
/* WARNING: Removing unreachable block (ram,0x0024c770) */
/* WARNING: Removing unreachable block (ram,0x0024ccb8) */
/* WARNING: Removing unreachable block (ram,0x0024cb64) */
/* WARNING: Removing unreachable block (ram,0x0024cb8c) */
/* WARNING: Removing unreachable block (ram,0x0024cca8) */
/* WARNING: Removing unreachable block (ram,0x0024cee4) */
/* WARNING: Removing unreachable block (ram,0x0024ca40) */

float * FUN_0024c770(undefined8 param_1,float param_2,float *param_3)

{
  uint uVar1;
  float *pfVar2;
  longlong lVar3;
  float fVar4;
  float fVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  float local_res7f3;
  double local_res7f7 [85];
  
  fVar5 = ABS(param_2);
  if ((uint)fVar5 < 0x3f490fdb) {
    if ((uint)fVar5 < 0x39800000) {
      *param_3 = param_2;
      param_3[1] = 1.0;
      return param_3;
    }
    dVar9 = (double)param_2 * (double)param_2;
    dVar7 = dVar9 * (double)param_2;
    dVar6 = dVar9 * dVar9;
    *param_3 = (float)(dVar7 * dVar6 * (dVar9 * 2.718311493989822e-06 + -0.00019839334836096632) +
                      dVar7 * (dVar9 * 0.008333329385889463 + -0.16666666641626524) +
                      (double)param_2);
    dVar7 = dVar9 * -0.499999997251031 + 1.0 + dVar6 * 0.04166662332373906;
    dVar6 = dVar9 * dVar6 * (dVar9 * 2.439044879627741e-05 + -0.001388676377460993);
    goto LAB_0024ced8;
  }
  if ((uint)fVar5 < 0x407b53d2) {
    if (0x4016cbe3 < (uint)fVar5) {
      lVar3 = 0;
      if ((uint)param_2 < 0x80000000) {
        lVar3 = 8;
      }
      dVar6 = *(double *)((longlong)&_LCPI134_12 + lVar3) + (double)param_2;
      dVar7 = dVar6 * dVar6;
      dVar9 = dVar7 * dVar7;
      *param_3 = -(float)(dVar6 * dVar7 * dVar9 *
                          (dVar7 * 2.718311493989822e-06 + -0.00019839334836096632) +
                         dVar6 + dVar6 * dVar7 *
                                 (dVar7 * 0.008333329385889463 + -0.16666666641626524));
      dVar6 = dVar7 * -0.499999997251031 + 1.0 + dVar9 * 0.04166662332373906 +
              dVar7 * dVar9 * (dVar7 * 2.439044879627741e-05 + -0.001388676377460993);
LAB_0024cb58:
      param_3[1] = -(float)dVar6;
      return param_3;
    }
    if ((int)param_2 < 0) {
      lVar3 = 0x628;
      goto LAB_0024cde0;
    }
    dVar7 = 1.5707963267948966 - (double)param_2;
    dVar9 = dVar7 * dVar7;
    dVar8 = dVar9 * dVar9;
    fVar5 = (float)(dVar9 * -0.499999997251031 + 1.0 + dVar8 * 0.04166662332373906 +
                   dVar9 * dVar8 * (dVar9 * 2.439044879627741e-05 + -0.001388676377460993));
  }
  else {
    if (0x40e231d5 < (uint)fVar5) {
      if (0x7f7fffff < (uint)fVar5) {
        *param_3 = param_2 - param_2;
        param_3[1] = param_2 - param_2;
        return param_3;
      }
      pfVar2 = param_3;
      local_res7f3 = param_2;
      FUN_00242598(param_2,param_3,local_res7f7);
      dVar7 = local_res7f7[0] * local_res7f7[0];
      dVar6 = dVar7 * dVar7;
      fVar5 = (float)(local_res7f7[0] * dVar7 * dVar6 *
                      (dVar7 * 2.718311493989822e-06 + -0.00019839334836096632) +
                     local_res7f7[0] +
                     local_res7f7[0] * dVar7 * (dVar7 * 0.008333329385889463 + -0.16666666641626524)
                     );
      uVar1 = (uint)pfVar2 & 3;
      fVar4 = (float)(dVar7 * -0.499999997251031 + 1.0 + dVar6 * 0.04166662332373906 +
                     dVar7 * dVar6 * (dVar7 * 2.439044879627741e-05 + -0.001388676377460993));
      if (uVar1 < 2) {
        if (((ulonglong)pfVar2 & 3) == 0) {
          *param_3 = fVar5;
          param_3[1] = fVar4;
          return param_3;
        }
        *param_3 = fVar4;
        param_3[1] = -fVar5;
        return param_3;
      }
      if (uVar1 == 2) {
        *param_3 = -fVar5;
        param_3[1] = -fVar4;
        return param_3;
      }
      *param_3 = -fVar4;
      param_3[1] = fVar5;
      return param_3;
    }
    if (0x40afeddf < (uint)fVar5) {
      lVar3 = 0;
      if ((uint)param_2 < 0x80000000) {
        lVar3 = 8;
      }
      dVar6 = *(double *)((longlong)&_LCPI134_9 + lVar3) + (double)param_2;
      dVar7 = dVar6 * dVar6;
      dVar9 = dVar7 * dVar7;
      *param_3 = (float)(dVar6 * dVar7 * dVar9 *
                         (dVar7 * 2.718311493989822e-06 + -0.00019839334836096632) +
                        dVar6 + dVar6 * dVar7 *
                                (dVar7 * 0.008333329385889463 + -0.16666666641626524));
      param_3[1] = (float)(dVar7 * -0.499999997251031 + 1.0 + dVar9 * 0.04166662332373906 +
                          dVar7 * dVar9 * (dVar7 * 2.439044879627741e-05 + -0.001388676377460993));
      return param_3;
    }
    if ((int)param_2 < 0) {
      dVar6 = (double)param_2 + 4.71238898038469;
      dVar7 = dVar6 * dVar6;
      dVar9 = dVar7 * dVar7;
      *param_3 = (float)(dVar7 * -0.499999997251031 + 1.0 + dVar9 * 0.04166662332373906 +
                        dVar7 * dVar9 * (dVar7 * 2.439044879627741e-05 + -0.001388676377460993));
      dVar6 = dVar6 * dVar7 * dVar9 * (dVar7 * 2.718311493989822e-06 + -0.00019839334836096632) +
              dVar6 + dVar6 * dVar7 * (dVar7 * 0.008333329385889463 + -0.16666666641626524);
      goto LAB_0024cb58;
    }
    lVar3 = 0x678;
LAB_0024cde0:
    dVar7 = (double)param_2 + **(double **)((longlong)&_GLOBAL_OFFSET_TABLE_ + lVar3);
    dVar9 = dVar7 * dVar7;
    dVar8 = dVar9 * dVar9;
    fVar5 = -(float)(dVar9 * -0.499999997251031 + 1.0 + dVar8 * 0.04166662332373906 +
                    dVar9 * dVar8 * (dVar9 * 2.439044879627741e-05 + -0.001388676377460993));
  }
  *param_3 = fVar5;
  dVar6 = dVar7 + dVar7 * dVar9 * (dVar9 * 0.008333329385889463 + -0.16666666641626524);
  dVar7 = dVar7 * dVar9 * dVar8 * (dVar9 * 2.718311493989822e-06 + -0.00019839334836096632);
LAB_0024ced8:
  param_3[1] = (float)(dVar7 + dVar6);
  return param_3;
}

