
/* WARNING: Removing unreachable block (ram,0x0026f284) */
/* WARNING: Removing unreachable block (ram,0x0026f298) */

undefined8 * _Qp_sub(undefined8 *param_1,undefined8 *param_2,double *param_3)

{
  undefined8 uVar1;
  undefined8 uVar2;
  
  uVar1 = *param_2;
  uVar2 = param_2[1];
  FUN_0026f5f0(uVar1,uVar2,-*param_3,param_3[1]);
  param_1[1] = uVar2;
  *param_1 = uVar1;
  return param_1;
}

