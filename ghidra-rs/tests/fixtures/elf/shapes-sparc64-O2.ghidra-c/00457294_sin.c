
/* WARNING: Removing unreachable block (ram,0x00457294) */
/* WARNING: Removing unreachable block (ram,0x004573d8) */
/* WARNING: Removing unreachable block (ram,0x00457308) */
/* WARNING: Removing unreachable block (ram,0x004574e0) */
/* WARNING: Removing unreachable block (ram,0x00457328) */
/* WARNING: Removing unreachable block (ram,0x004573d0) */

double sin(double __x)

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
    if (0x3e4fffff < local_res7e7) {
      dVar1 = __x * __x;
      return __x + __x * dVar1 *
                   (dVar1 * (dVar1 * dVar1 * dVar1 *
                             (dVar1 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                            dVar1 * (dVar1 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                            0.00833333333332249) + -0.16666666666666632);
    }
    if (local_res7e7 < 0x100000) {
      return __x;
    }
    return __x;
  }
  if (0x7fefffff < local_res7e7) {
    return __x - __x;
  }
  FUN_00449b7c();
  in_o0 = in_o0 & 3;
  dVar1 = local_res7ef * local_res7ef;
  dVar2 = dVar1 * dVar1;
  if (in_o0 < 2) {
    if (in_o0 == 0) {
      return local_res7ef -
             (local_res7ef * dVar1 * 0.16666666666666632 +
             (dVar1 * (local_res7f7 * 0.5 -
                      local_res7ef * dVar1 *
                      (dVar1 * dVar2 * (dVar1 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                      dVar1 * (dVar1 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                      0.00833333333332249)) - local_res7f7));
    }
    dVar3 = 1.0 - dVar1 * 0.5;
    return dVar3 + ((1.0 - dVar3) - dVar1 * 0.5) +
                   (dVar1 * (dVar1 * (dVar1 * (dVar1 * 2.480158728947673e-05 + -0.001388888888887411
                                              ) + 0.0416666666666666) +
                            dVar2 * dVar2 *
                            (dVar1 * (dVar1 * -1.1359647557788195e-11 + 2.087572321298175e-09) +
                            -2.7557314351390663e-07)) - local_res7ef * local_res7f7);
  }
  if (in_o0 == 2) {
    return -(local_res7ef -
            (local_res7ef * dVar1 * 0.16666666666666632 +
            (dVar1 * (local_res7f7 * 0.5 -
                     local_res7ef * dVar1 *
                     (dVar1 * dVar2 * (dVar1 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                     dVar1 * (dVar1 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                     0.00833333333332249)) - local_res7f7)));
  }
  dVar3 = 1.0 - dVar1 * 0.5;
  return -(dVar3 + ((1.0 - dVar3) - dVar1 * 0.5) +
                   (dVar1 * (dVar1 * (dVar1 * (dVar1 * 2.480158728947673e-05 + -0.001388888888887411
                                              ) + 0.0416666666666666) +
                            dVar2 * dVar2 *
                            (dVar1 * (dVar1 * -1.1359647557788195e-11 + 2.087572321298175e-09) +
                            -2.7557314351390663e-07)) - local_res7ef * local_res7f7));
}

