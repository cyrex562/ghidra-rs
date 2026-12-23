
double tan_f64(double param_1)

{
  bool bVar1;
  uint uVar2;
  ulonglong uVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double local_30;
  double dStack_28;
  
  uVar3 = (ulonglong)param_1 >> 0x20 & 0x7fffffff;
  if (uVar3 < 0x3fe921fc) {
    dVar4 = param_1;
    if (0xf8 < uVar3 >> 0x16) {
      dVar5 = (0.7853981633974483 - ABS(param_1)) + 3.061616997868383e-17;
      dVar4 = dVar5;
      if (((ulonglong)param_1 & 0x7ffffff800000000) < 0x3fe5942700000001) {
        dVar4 = param_1;
      }
      dVar6 = dVar4 * dVar4;
      dVar7 = dVar6 * dVar6;
      dVar6 = dVar4 * dVar6 * 0.3333333333333341 +
              dVar6 * (dVar4 * dVar6 *
                       (((((7.817944429395571e-05 - dVar7 * 1.8558637485527546e-05) * dVar7 +
                          0.0005880412408202641) * dVar7 + 0.0035920791075913124) * dVar7 +
                        0.021869488294859542) * dVar7 + 0.13333333333320124 +
                       dVar6 * (((((dVar7 * 2.590730518636337e-05 + 7.140724913826082e-05) * dVar7 +
                                  0.0002464631348184699) * dVar7 + 0.0014562094543252903) * dVar7 +
                                0.0088632398235993) * dVar7 + 0.05396825397622605)) + 0.0) + 0.0;
      dVar4 = dVar4 + dVar6;
      if (0x3fe5942700000000 < ((ulonglong)param_1 & 0x7ffffff800000000)) {
        dVar5 = dVar5 + (dVar6 - (dVar4 * dVar4) / (dVar4 + 1.0));
        dVar5 = 1.0 - (dVar5 + dVar5);
        dVar4 = -dVar5;
        if (-1 < (longlong)param_1) {
          dVar4 = dVar5;
        }
      }
    }
  }
  else if (uVar3 >> 0x14 < 0x7ff) {
    uVar2 = rem_pio2(param_1,(double (*) [2])&local_30);
    uVar3 = (ulonglong)local_30 & 0x7ffffff800000000;
    dVar5 = local_30;
    if (0x3fe5942700000000 < uVar3) {
      bVar1 = -1 < (longlong)local_30;
      dVar4 = ABS(local_30);
      local_30 = (double)((ulonglong)local_30 >> 0x3f);
      dVar5 = -dStack_28;
      if (bVar1) {
        dVar5 = dStack_28;
      }
      dVar5 = (0.7853981633974483 - dVar4) + (3.061616997868383e-17 - dVar5);
      dStack_28 = 0.0;
    }
    dVar4 = dVar5 * dVar5;
    dVar6 = dVar4 * dVar4;
    dVar6 = dVar5 * dVar4 * 0.3333333333333341 +
            dStack_28 +
            dVar4 * (dStack_28 +
                    dVar5 * dVar4 *
                    (dVar6 * (dVar6 * (dVar6 * (dVar6 * (dVar6 * -1.8558637485527546e-05 +
                                                        7.817944429395571e-05) +
                                               0.0005880412408202641) + 0.0035920791075913124) +
                             0.021869488294859542) + 0.13333333333320124 +
                    dVar4 * (dVar6 * (dVar6 * (dVar6 * (dVar6 * (dVar6 * 2.590730518636337e-05 +
                                                                7.140724913826082e-05) +
                                                       0.0002464631348184699) +
                                              0.0014562094543252903) + 0.0088632398235993) +
                            0.05396825397622605)));
    dVar4 = dVar5 + dVar6;
    if (uVar3 < 0x3fe5942700000001) {
      if ((uVar2 & 1) != 0) {
        dVar7 = (double)((ulonglong)(-1.0 / dVar4) & 0xffffffff00000000);
        dVar4 = (-1.0 / dVar4) *
                ((double)((ulonglong)dVar4 & 0xffffffff00000000) * dVar7 + 1.0 +
                (dVar6 - ((double)((ulonglong)dVar4 & 0xffffffff00000000) - dVar5)) * dVar7) + dVar7
        ;
      }
    }
    else {
      dVar7 = 1.0;
      if ((uVar2 & 1) != 0) {
        dVar7 = -1.0;
      }
      dVar5 = dVar5 + (dVar6 - (dVar4 * dVar4) / (dVar7 + dVar4));
      dVar7 = dVar7 - (dVar5 + dVar5);
      dVar4 = -dVar7;
      if (((ulonglong)local_30 & 1) == 0) {
        dVar4 = dVar7;
      }
    }
  }
  else {
    dVar4 = param_1 - param_1;
  }
  return dVar4;
}

