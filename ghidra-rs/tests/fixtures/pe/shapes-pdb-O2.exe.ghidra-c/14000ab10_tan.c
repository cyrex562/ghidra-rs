
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

double __cdecl tan(double param_1)

{
  double dVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined4 uVar5;
  uint uVar6;
  double dVar7;
  double dVar8;
  double local_30 [4];
  
  uVar2 = (uint)((ulonglong)param_1 >> 0x20) & 0x7fffffff;
  uVar3 = (ulonglong)uVar2;
  if (uVar3 < 0x3fe921fc) {
    if (0x3e3fffff < uVar2) {
      uVar3 = (ulonglong)param_1 & 0x7ffffff800000000;
      dVar1 = param_1;
      if (0x3fe5942700000000 < uVar3) {
        dVar1 = (double)((ulonglong)param_1 >> 0x3f);
        param_1 = (0.7853981633974483 - ABS(param_1)) + 3.061616997868383e-17;
      }
      dVar7 = param_1 * param_1;
      dVar8 = dVar7 * dVar7;
      dVar8 = param_1 * dVar7 * 0.3333333333333341 +
              (((((((dVar8 * 2.590730518636337e-05 + 7.140724913826082e-05) * dVar8 +
                   0.0002464631348184699) * dVar8 + 0.0014562094543252903) * dVar8 +
                 0.0088632398235993) * dVar8 + 0.05396825397622605) * dVar7 +
               ((((7.817944429395571e-05 - dVar8 * 1.8558637485527546e-05) * dVar8 +
                 0.0005880412408202641) * dVar8 + 0.0035920791075913124) * dVar8 +
               0.021869488294859542) * dVar8 + 0.13333333333320124) * param_1 * dVar7 + 0.0) * dVar7
              + 0.0;
      dVar7 = param_1 + dVar8;
      if (uVar3 < 0x3fe5942700000001) {
                    /* WARNING: Read-only address (ram,0x00014002a9b0) is written */
        return dVar7;
      }
      dVar7 = param_1 + (dVar8 - (dVar7 * dVar7) / (dVar7 + 1.0));
      dVar7 = 1.0 - (dVar7 + dVar7);
      if (((ulonglong)dVar1 & 1) != 0) {
        dVar7 = -dVar7;
      }
      return dVar7;
    }
    if (0xfffff < uVar2) {
      return param_1;
    }
  }
  else {
    if (0x7fefffff < uVar2) {
      return param_1 - param_1;
    }
    uVar2 = rem_pio2(param_1,(double (*) [2])local_30);
    uVar5 = SUB84(local_30[1],0);
    uVar6 = (uint)((ulonglong)local_30[1] >> 0x20);
    uVar4 = (ulonglong)local_30[0] & 0x7ffffff800000000;
    if (0x3fe5942700000000 < uVar4) {
      uVar3 = (ulonglong)local_30[0] >> 0x3f;
      if ((longlong)local_30[0] < 0) {
        uVar6 = uVar6 ^ 0x80000000;
      }
      local_30[0] = (3.061616997868383e-17 - (double)CONCAT44(uVar6,uVar5)) +
                    (0.7853981633974483 -
                    (double)((ulonglong)local_30[0] & (ulonglong)DAT_14002a9b0));
      uVar5 = 0;
      uVar6 = 0;
    }
    dVar1 = local_30[0] * local_30[0];
    dVar7 = dVar1 * dVar1;
    dVar1 = local_30[0] * dVar1 * 0.3333333333333341 +
            (((((((dVar7 * 2.590730518636337e-05 + 7.140724913826082e-05) * dVar7 +
                 0.0002464631348184699) * dVar7 + 0.0014562094543252903) * dVar7 +
               0.0088632398235993) * dVar7 + 0.05396825397622605) * dVar1 +
             ((((dVar7 * -1.8558637485527546e-05 + 7.817944429395571e-05) * dVar7 +
               0.0005880412408202641) * dVar7 + 0.0035920791075913124) * dVar7 +
             0.021869488294859542) * dVar7 + 0.13333333333320124) * local_30[0] * dVar1 +
            (double)CONCAT44(uVar6,uVar5)) * dVar1 + (double)CONCAT44(uVar6,uVar5);
    param_1 = local_30[0] + dVar1;
    if (0x3fe5942700000000 < uVar4) {
      local_30[0] = local_30[0] +
                    (dVar1 - (param_1 * param_1) /
                             (*(double *)(&DAT_14002aa58 + (ulonglong)((uVar2 & 1) == 0) * 8) +
                             param_1));
      dVar1 = *(double *)(&DAT_14002aa58 + (ulonglong)((uVar2 & 1) == 0) * 8) -
              (local_30[0] + local_30[0]);
      if ((uVar3 & 1) != 0) {
        dVar1 = -dVar1;
      }
      return dVar1;
    }
    if ((uVar2 & 1) != 0) {
      dVar7 = (double)((ulonglong)(-1.0 / param_1) & 0xffffffff00000000);
      return ((dVar1 - ((double)((ulonglong)param_1 & 0xffffffff00000000) - local_30[0])) * dVar7 +
             (double)((ulonglong)param_1 & 0xffffffff00000000) * dVar7 + 1.0) * (-1.0 / param_1) +
             dVar7;
    }
  }
  return param_1;
}

