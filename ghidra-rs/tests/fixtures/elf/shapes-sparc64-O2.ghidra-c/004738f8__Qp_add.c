
/* WARNING: Removing unreachable block (ram,0x004738f8) */
/* WARNING: Removing unreachable block (ram,0x00473908) */

undefined8 * _Qp_add(undefined8 *param_1,undefined8 *param_2,undefined8 *param_3)

{
  undefined8 uVar1;
  undefined8 uVar2;
  
  uVar1 = *param_2;
  uVar2 = param_2[1];
  FUN_00472490(uVar1,uVar2,*param_3,param_3[1]);
  param_1[1] = uVar2;
  *param_1 = uVar1;
  return param_1;
}

