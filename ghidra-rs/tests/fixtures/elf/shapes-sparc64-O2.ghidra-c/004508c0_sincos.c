
/* WARNING: Removing unreachable block (ram,0x004508c0) */
/* WARNING: Removing unreachable block (ram,0x00450b00) */
/* WARNING: Removing unreachable block (ram,0x0045096c) */
/* WARNING: Removing unreachable block (ram,0x00450cf4) */
/* WARNING: Removing unreachable block (ram,0x00450af8) */

void sincos(double __x,double *__sinx,double *__cosx)

{
  uint in_o0;
  double dVar1;
  double dVar2;
  double dVar3;
  double dVar4;
  uint local_res7e7;
  double local_res7ef;
  double local_res7f7;
  
  local_res7e7 = (uint)((ulonglong)__x >> 0x20);
  local_res7e7 = local_res7e7 & 0x7fffffff;
  if (local_res7e7 < 0x3fe921fc) {
    if (local_res7e7 < 0x3e46a09e) {
      *__sinx = __x;
      *__cosx = 1.0;
      return;
    }
    dVar4 = __x * __x;
    dVar2 = dVar4 * dVar4;
    dVar1 = (double)fzerod();
    dVar3 = 1.0 - dVar4 * 0.5;
    *__sinx = __x + __x * dVar4 *
                    (dVar4 * (dVar4 * dVar2 *
                              (dVar4 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                             dVar4 * (dVar4 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                             0.00833333333332249) + -0.16666666666666632);
    *__cosx = dVar3 + ((1.0 - dVar3) - dVar4 * 0.5) +
                      dVar4 * (dVar4 * (dVar4 * (dVar4 * 2.480158728947673e-05 +
                                                -0.001388888888887411) + 0.0416666666666666) +
                              dVar2 * dVar2 *
                              (dVar4 * (dVar4 * -1.1359647557788195e-11 + 2.087572321298175e-09) +
                              -2.7557314351390663e-07)) + __x * -dVar1;
    return;
  }
  if (0x7fefffff < local_res7e7) {
    *__sinx = __x - __x;
    *__cosx = __x - __x;
    return;
  }
  FUN_00449b7c();
  dVar2 = local_res7ef * local_res7ef;
  dVar3 = dVar2 * dVar2;
  dVar4 = local_res7ef -
          (local_res7ef * dVar2 * 0.16666666666666632 +
          (dVar2 * (local_res7f7 * 0.5 -
                   local_res7ef * dVar2 *
                   (dVar2 * dVar3 * (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                   dVar2 * (dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                   0.00833333333332249)) - local_res7f7));
  dVar1 = 1.0 - dVar2 * 0.5;
  in_o0 = in_o0 & 3;
  dVar1 = dVar1 + ((1.0 - dVar1) - dVar2 * 0.5) +
                  (dVar2 * (dVar2 * (dVar2 * (dVar2 * 2.480158728947673e-05 + -0.001388888888887411)
                                    + 0.0416666666666666) +
                           dVar3 * dVar3 *
                           (dVar2 * (dVar2 * -1.1359647557788195e-11 + 2.087572321298175e-09) +
                           -2.7557314351390663e-07)) - local_res7ef * local_res7f7);
  if (1 < in_o0) {
    if (in_o0 == 2) {
      *__sinx = -dVar4;
      *__cosx = -dVar1;
      return;
    }
    *__sinx = -dVar1;
    *__cosx = dVar4;
    return;
  }
  if (in_o0 == 0) {
    *__sinx = dVar4;
    *__cosx = dVar1;
    return;
  }
  *__sinx = dVar1;
  *__cosx = -dVar4;
  return;
}

