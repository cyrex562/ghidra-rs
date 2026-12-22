
/* WARNING: Removing unreachable block (ram,0x004689b4) */
/* WARNING: Removing unreachable block (ram,0x00468b40) */
/* WARNING: Removing unreachable block (ram,0x00468a4c) */
/* WARNING: Removing unreachable block (ram,0x00468a2c) */
/* WARNING: Removing unreachable block (ram,0x00468b38) */

double cos(double __x)

{
  uint in_o0;
  double dVar1;
  double dVar2;
  double dVar3;
  uint local_res7e7;
  double local_res7ef;
  double local_res7f7;
  
  local_res7e7 = (uint)((ulonglong)__x >> 0x20);
  local_res7e7 = local_res7e7 & 0x7fffffff;
  if (local_res7e7 < 0x3fe921fc) {
    if (local_res7e7 < 0x3e46a09e) {
      return 1.0;
    }
    dVar3 = __x * __x;
    dVar1 = 1.0 - dVar3 * 0.5;
    dVar2 = (double)fzerod();
    return dVar1 + ((1.0 - dVar1) - dVar3 * 0.5) +
                   dVar3 * (dVar3 * (dVar3 * (dVar3 * 2.480158728947673e-05 + -0.001388888888887411)
                                    + 0.0416666666666666) +
                           dVar3 * dVar3 * dVar3 * dVar3 *
                           (dVar3 * (dVar3 * -1.1359647557788195e-11 + 2.087572321298175e-09) +
                           -2.7557314351390663e-07)) + __x * -dVar2;
  }
  if (0x7fefffff < local_res7e7) {
    return __x - __x;
  }
  FUN_00449b7c();
  in_o0 = in_o0 & 3;
  dVar1 = local_res7ef * local_res7ef;
  dVar2 = dVar1 * dVar1;
  if (1 < in_o0) {
    if (in_o0 == 2) {
      dVar3 = 1.0 - dVar1 * 0.5;
      return -(dVar3 + ((1.0 - dVar3) - dVar1 * 0.5) +
                       (dVar1 * (dVar1 * (dVar1 * (dVar1 * 2.480158728947673e-05 +
                                                  -0.001388888888887411) + 0.0416666666666666) +
                                dVar2 * dVar2 *
                                (dVar1 * (dVar1 * -1.1359647557788195e-11 + 2.087572321298175e-09) +
                                -2.7557314351390663e-07)) - local_res7ef * local_res7f7));
    }
    return local_res7ef -
           (local_res7ef * dVar1 * 0.16666666666666632 +
           (dVar1 * (local_res7f7 * 0.5 -
                    local_res7ef * dVar1 *
                    (dVar1 * dVar2 * (dVar1 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                    dVar1 * (dVar1 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                    0.00833333333332249)) - local_res7f7));
  }
  if (in_o0 == 0) {
    dVar3 = 1.0 - dVar1 * 0.5;
    return dVar3 + ((1.0 - dVar3) - dVar1 * 0.5) +
                   (dVar1 * (dVar1 * (dVar1 * (dVar1 * 2.480158728947673e-05 + -0.001388888888887411
                                              ) + 0.0416666666666666) +
                            dVar2 * dVar2 *
                            (dVar1 * (dVar1 * -1.1359647557788195e-11 + 2.087572321298175e-09) +
                            -2.7557314351390663e-07)) - local_res7ef * local_res7f7);
  }
  return -(local_res7ef -
          (local_res7ef * dVar1 * 0.16666666666666632 +
          (dVar1 * (local_res7f7 * 0.5 -
                   local_res7ef * dVar1 *
                   (dVar1 * dVar2 * (dVar1 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                   dVar1 * (dVar1 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                   0.00833333333332249)) - local_res7f7)));
}

