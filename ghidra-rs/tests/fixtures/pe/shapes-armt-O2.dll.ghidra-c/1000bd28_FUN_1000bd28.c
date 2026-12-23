
void FUN_1000bd28(float param_1,float *param_2)

{
  uint uVar1;
  float fVar2;
  double *pdVar3;
  float fVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  double local_18;
  
  fVar2 = ABS(param_1);
  if ((uint)fVar2 < 0x3f490fdb) {
    if ((uint)fVar2 < 0x39800000) {
      *param_2 = param_1;
      param_2[1] = 1.0;
      return;
    }
    dVar5 = (double)param_1;
    dVar6 = dVar5 * dVar5;
    dVar7 = dVar6 * dVar6;
    dVar8 = dVar6 * dVar5;
LAB_1000be2e:
    fVar2 = (float)(dVar6 * -0.499999997251031 + 1.0 + dVar7 * 0.04166662332373906 +
                   dVar6 * dVar7 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993));
    fVar4 = (float)(dVar5 + dVar8 * (dVar6 * 0.008333329385889463 + -0.16666666641626524) +
                   dVar8 * dVar7 * (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632));
  }
  else if ((uint)fVar2 < 0x407b53d2) {
    if ((uint)fVar2 < 0x4016cbe4) {
      dVar5 = 1.5707963267948966;
      if (-1 < (int)param_1) {
        dVar5 = 1.5707963267948966 - (double)param_1;
        dVar6 = dVar5 * dVar5;
        dVar7 = dVar6 * dVar6;
        dVar5 = dVar5 + dVar5 * dVar6 * (dVar6 * 0.008333329385889463 + -0.16666666641626524) +
                dVar5 * dVar6 * dVar7 * (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632);
        fVar2 = (float)(dVar6 * -0.499999997251031 + 1.0 + dVar7 * 0.04166662332373906 +
                       dVar6 * dVar7 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993));
        goto LAB_1000beec;
      }
LAB_1000be84:
      dVar5 = (double)param_1 + dVar5;
      dVar6 = dVar5 * dVar5;
      dVar7 = dVar6 * dVar6;
      dVar5 = dVar5 + dVar5 * dVar6 * (dVar6 * 0.008333329385889463 + -0.16666666641626524) +
              dVar5 * dVar6 * dVar7 * (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632);
      fVar2 = -(float)(dVar6 * -0.499999997251031 + 1.0 + dVar7 * 0.04166662332373906 +
                      dVar6 * dVar7 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993));
LAB_1000beec:
      *param_2 = fVar2;
      param_2[1] = (float)dVar5;
      return;
    }
    pdVar3 = (double *)&DAT_1000c170;
    if ((uint)param_1 < 0x80000000) {
      pdVar3 = (double *)&DAT_1000c178;
    }
    dVar5 = *pdVar3 + (double)param_1;
    dVar6 = dVar5 * dVar5;
    dVar7 = dVar6 * dVar6;
    fVar2 = -(float)(dVar6 * -0.499999997251031 + 1.0 + dVar7 * 0.04166662332373906 +
                    dVar6 * dVar7 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993));
    fVar4 = -(float)(dVar5 + dVar5 * dVar6 * (dVar6 * 0.008333329385889463 + -0.16666666641626524) +
                    dVar5 * dVar6 * dVar7 *
                    (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632));
  }
  else {
    if (0x40e231d5 < (uint)fVar2) {
      if ((uint)fVar2 >> 0x17 < 0xff) {
        uVar1 = FUN_10005f98(param_1,&local_18);
        dVar5 = local_18 * local_18;
        dVar6 = dVar5 * dVar5;
        fVar4 = (float)(dVar5 * -0.499999997251031 + 1.0 + dVar6 * 0.04166662332373906 +
                       dVar5 * dVar6 * (dVar5 * 2.439044879627741e-05 + -0.001388676377460993));
        fVar2 = (float)(local_18 +
                        local_18 * dVar5 * (dVar5 * 0.008333329385889463 + -0.16666666641626524) +
                       local_18 * dVar5 * dVar6 *
                       (dVar5 * 2.718311493989822e-06 + -0.00019839334836096632));
        switch(uVar1 & 3) {
        case 1:
          fVar2 = -fVar2;
          break;
        case 2:
          fVar4 = -fVar4;
          fVar2 = -fVar2;
        case 0:
          *param_2 = fVar2;
          param_2[1] = fVar4;
          return;
        case 3:
          fVar4 = -fVar4;
        }
        *param_2 = fVar4;
        param_2[1] = fVar2;
        return;
      }
      fVar2 = param_1 - param_1;
      *param_2 = fVar2;
      goto LAB_1000bf8e;
    }
    if (0x40afeddf < (uint)fVar2) {
      pdVar3 = (double *)&DAT_1000c150;
      if ((uint)param_1 < 0x80000000) {
        pdVar3 = (double *)&DAT_1000c158;
      }
      dVar5 = *pdVar3 + (double)param_1;
      dVar6 = dVar5 * dVar5;
      dVar7 = dVar6 * dVar6;
      dVar8 = dVar5 * dVar6;
      goto LAB_1000be2e;
    }
    if (-1 < (int)param_1) {
      dVar5 = -4.71238898038469;
      goto LAB_1000be84;
    }
    dVar5 = (double)param_1 + 4.71238898038469;
    dVar6 = dVar5 * dVar5;
    dVar7 = dVar6 * dVar6;
    fVar4 = (float)(dVar6 * -0.499999997251031 + 1.0 + dVar7 * 0.04166662332373906 +
                   dVar6 * dVar7 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993));
    fVar2 = -(float)(dVar5 + dVar5 * dVar6 * (dVar6 * 0.008333329385889463 + -0.16666666641626524) +
                    dVar5 * dVar6 * dVar7 *
                    (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632));
  }
  *param_2 = fVar4;
LAB_1000bf8e:
  param_2[1] = fVar2;
  return;
}

