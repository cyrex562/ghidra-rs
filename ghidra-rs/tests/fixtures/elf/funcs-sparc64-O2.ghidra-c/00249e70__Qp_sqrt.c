
/* WARNING: Removing unreachable block (ram,0x00249e9c) */
/* WARNING: Removing unreachable block (ram,0x00249e70) */
/* WARNING: Removing unreachable block (ram,0x00249e8c) */
/* WARNING: Removing unreachable block (ram,0x00249e84) */

undefined8 * _Qp_sqrt(undefined8 local_res7ef,undefined8 *param_2,undefined8 *param_3)

{
  double dVar1;
  undefined8 local_res7df;
  double local_res7e7;
  undefined8 local_res7f7;
  
  dVar1 = (double)param_3[1];
  local_res7df = *param_3;
  local_res7e7 = dVar1;
  _Qp_qtod(&local_res7df);
  dVar1 = sqrt(dVar1);
  _Qp_dtoq(dVar1,dVar1,&local_res7ef);
  param_2[1] = local_res7f7;
  *param_2 = local_res7ef;
  return param_2;
}

