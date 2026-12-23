
double __cdecl tan(double param_1)

{
  uint uVar1;
  uint uVar2;
  bool bVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double in_stack_ffffffb8;
  double (*in_stack_ffffffc0) [2];
  uint uStack_2c;
  uint uStack_24;
  double local_20;
  double local_18;
  
  uStack_24 = (uint)((ulonglong)param_1 >> 0x20);
  uVar1 = uStack_24 & 0x7fffffff;
  if (uVar1 < 0x3fe921fc) {
    if (uVar1 < 0x3e400000) {
      return param_1;
    }
    bVar3 = 0x3fe59427 < (uStack_24 & 0x7ffffff8);
    if (bVar3) {
      uStack_24 = uStack_24 >> 0x1f;
      param_1 = (0.7853981633974483 - ABS(param_1)) + 3.061616997868383e-17;
    }
    dVar4 = param_1 * param_1;
    dVar6 = dVar4 * dVar4;
    dVar4 = param_1 * dVar4 * 0.3333333333333341 +
            (((((((dVar6 * 2.590730518636337e-05 + 7.140724913826082e-05) * dVar6 +
                 0.0002464631348184699) * dVar6 + 0.0014562094543252903) * dVar6 +
               0.0088632398235993) * dVar6 + 0.05396825397622605) * dVar4 +
             ((((7.817944429395571e-05 - dVar6 * 1.8558637485527546e-05) * dVar6 +
               0.0005880412408202641) * dVar6 + 0.0035920791075913124) * dVar6 +
             0.021869488294859542) * dVar6 + 0.13333333333320124) * param_1 * dVar4 + 0.0) * dVar4 +
            0.0;
    dVar5 = param_1 + dVar4;
    if (bVar3) {
      dVar4 = param_1 + (dVar4 - (dVar5 * dVar5) / (dVar5 + 1.0));
      dVar4 = 1.0 - (dVar4 + dVar4);
      if ((uStack_24 & 1) != 0) {
        dVar4 = -dVar4;
      }
      return dVar4;
    }
  }
  else {
    if (0x7fefffff < uVar1) {
      return param_1 - param_1;
    }
    uVar1 = rem_pio2(in_stack_ffffffb8,in_stack_ffffffc0);
    uStack_2c = (uint)((ulonglong)local_20 >> 0x20);
    uVar2 = uStack_2c & 0x7ffffff8;
    bVar3 = 0x3fe59427 < uVar2;
    if (bVar3) {
      uVar2 = uStack_2c >> 0x1f;
      if ((longlong)local_20 < 0) {
        local_18 = -local_18;
      }
      dVar4 = 3.061616997868383e-17 - local_18;
      local_18 = 0.0;
      local_20 = dVar4 + (0.7853981633974483 - ABS(local_20));
    }
    dVar4 = local_20 * local_20;
    dVar6 = dVar4 * dVar4;
    dVar6 = local_20 * dVar4 * 0.3333333333333341 +
            (((((((dVar6 * 2.590730518636337e-05 + 7.140724913826082e-05) * dVar6 +
                 0.0002464631348184699) * dVar6 + 0.0014562094543252903) * dVar6 +
               0.0088632398235993) * dVar6 + 0.05396825397622605) * dVar4 +
             ((((dVar6 * -1.8558637485527546e-05 + 7.817944429395571e-05) * dVar6 +
               0.0005880412408202641) * dVar6 + 0.0035920791075913124) * dVar6 +
             0.021869488294859542) * dVar6 + 0.13333333333320124) * local_20 * dVar4 + local_18) *
            dVar4 + local_18;
    dVar4 = local_20 + dVar6;
    if (bVar3) {
      dVar4 = local_20 +
              (dVar6 - (dVar4 * dVar4) /
                       (*(double *)(&DAT_004378b8 + (uint)((uVar1 & 1) == 0) * 8) + dVar4));
      dVar4 = *(double *)(&DAT_004378b8 + (uint)((uVar1 & 1) == 0) * 8) - (dVar4 + dVar4);
      if ((uVar2 & 1) != 0) {
        dVar4 = -dVar4;
      }
      return dVar4;
    }
    if ((uVar1 & 1) == 0) {
      return dVar4;
    }
    dVar5 = (double)((ulonglong)(-1.0 / dVar4) & 0xffffffff00000000);
    dVar5 = ((dVar6 - ((double)((ulonglong)dVar4 & 0xffffffff00000000) - local_20)) * dVar5 +
            (double)((ulonglong)dVar4 & 0xffffffff00000000) * dVar5 + 1.0) * (-1.0 / dVar4) + dVar5;
  }
  return dVar5;
}

