
/* WARNING: Removing unreachable block (ram,0x002451b4) */
/* WARNING: Removing unreachable block (ram,0x00245450) */
/* WARNING: Removing unreachable block (ram,0x0024522c) */
/* WARNING: Removing unreachable block (ram,0x002454f8) */
/* WARNING: Removing unreachable block (ram,0x00245448) */
/* WARNING: Removing unreachable block (ram,0x0024524c) */

double tan(double __x)

{
  uint in_o0;
  ulonglong uVar1;
  longlong lVar2;
  ulonglong uVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  double local_res7ef;
  double local_res7f7;
  
  uVar3 = (ulonglong)__x >> 0x20 & 0x7fffffff;
  if (uVar3 < 0x3fe921fc) {
    if (uVar3 < 0x3e400000) {
      if (uVar3 < 0x100000) {
        return __x;
      }
      return __x;
    }
    dVar5 = (0.7853981633974483 - ABS(__x)) + 3.061616997868383e-17;
    dVar4 = __x;
    if (0x3fe5942700000000 < ((ulonglong)__x & 0x7ffffff800000000)) {
      dVar4 = dVar5;
    }
    dVar6 = dVar4 * dVar4;
    dVar8 = dVar6 * dVar6;
    dVar7 = (double)fzerod();
    dVar6 = dVar4 * dVar6 * 0.3333333333333341 +
            dVar6 * (dVar4 * dVar6 *
                     (dVar8 * (dVar8 * (dVar8 * (dVar8 * (dVar8 * -1.8558637485527546e-05 +
                                                         7.817944429395571e-05) +
                                                0.0005880412408202641) + 0.0035920791075913124) +
                              0.021869488294859542) + 0.13333333333320124 +
                     dVar6 * (dVar8 * (dVar8 * (dVar8 * (dVar8 * (dVar8 * 2.590730518636337e-05 +
                                                                 7.140724913826082e-05) +
                                                        0.0002464631348184699) +
                                               0.0014562094543252903) + 0.0088632398235993) +
                             0.05396825397622605)) + dVar7) + dVar7;
    dVar4 = dVar4 + dVar6;
    if (0x3fe5942700000000 < ((ulonglong)__x & 0x7ffffff800000000)) {
      dVar5 = dVar5 + (dVar6 - (dVar4 * dVar4) / (dVar4 + 1.0));
      dVar4 = 1.0 - (dVar5 + dVar5);
      if ((longlong)__x < 0) {
        dVar4 = -dVar4;
      }
      return dVar4;
    }
  }
  else {
    if (0x7fefffff < uVar3) {
      return __x - __x;
    }
    FUN_00246cdc();
    uVar1 = (ulonglong)local_res7ef & 0x7ffffff800000000;
    uVar3 = 0;
    if (0x3fe5942700000000 < uVar1) {
      if ((longlong)local_res7ef < 0) {
        local_res7f7 = -local_res7f7;
      }
      uVar3 = (ulonglong)local_res7ef >> 0x3f;
      local_res7ef = (0.7853981633974483 - ABS(local_res7ef)) +
                     (3.061616997868383e-17 - local_res7f7);
      local_res7f7 = (double)fzerod();
    }
    dVar4 = local_res7ef * local_res7ef;
    dVar5 = dVar4 * dVar4;
    dVar5 = local_res7ef * dVar4 * 0.3333333333333341 +
            local_res7f7 +
            dVar4 * (local_res7f7 +
                    local_res7ef * dVar4 *
                    (dVar5 * (dVar5 * (dVar5 * (dVar5 * (dVar5 * -1.8558637485527546e-05 +
                                                        7.817944429395571e-05) +
                                               0.0005880412408202641) + 0.0035920791075913124) +
                             0.021869488294859542) + 0.13333333333320124 +
                    dVar4 * (dVar5 * (dVar5 * (dVar5 * (dVar5 * (dVar5 * 2.590730518636337e-05 +
                                                                7.140724913826082e-05) +
                                                       0.0002464631348184699) +
                                              0.0014562094543252903) + 0.0088632398235993) +
                            0.05396825397622605)));
    dVar4 = local_res7ef + dVar5;
    if (0x3fe5942700000000 < uVar1) {
      lVar2 = 0;
      if ((in_o0 & 1) == 0) {
        lVar2 = 8;
      }
      dVar4 = local_res7ef +
              (dVar5 - (dVar4 * dVar4) / (*(double *)((longlong)&_LCPI118_17 + lVar2) + dVar4));
      dVar4 = *(double *)((longlong)&_LCPI118_17 + lVar2) - (dVar4 + dVar4);
      if (uVar3 != 0) {
        dVar4 = -dVar4;
      }
      return dVar4;
    }
    if ((in_o0 & 1) != 0) {
      dVar6 = (double)((ulonglong)(-1.0 / dVar4) & 0xffffffff00000000);
      dVar4 = (-1.0 / dVar4) *
              ((double)((ulonglong)dVar4 & 0xffffffff00000000) * dVar6 + 1.0 +
              (dVar5 - ((double)((ulonglong)dVar4 & 0xffffffff00000000) - local_res7ef)) * dVar6) +
              dVar6;
    }
  }
  return dVar4;
}

