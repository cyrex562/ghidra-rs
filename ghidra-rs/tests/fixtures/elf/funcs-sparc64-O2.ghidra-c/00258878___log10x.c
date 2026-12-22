
/* WARNING: Removing unreachable block (ram,0x0025889c) */
/* WARNING: Removing unreachable block (ram,0x00258878) */
/* WARNING: Removing unreachable block (ram,0x00258888) */
/* WARNING: Removing unreachable block (ram,0x00258880) */

undefined8 *
__log10x(undefined8 local_res7ef,undefined8 *param_2,undefined8 param_3,undefined8 param_4)

{
  undefined2 local_res7f7;
  
  __extendxftf2(param_3,param_4);
  FUN_00257244();
  __trunctfxf2(&local_res7ef);
  *(undefined2 *)(param_2 + 1) = local_res7f7;
  *param_2 = local_res7ef;
  return param_2;
}

