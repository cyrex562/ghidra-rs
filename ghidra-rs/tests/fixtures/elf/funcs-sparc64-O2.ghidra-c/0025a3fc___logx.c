
/* WARNING: Removing unreachable block (ram,0x0025a420) */
/* WARNING: Removing unreachable block (ram,0x0025a3fc) */
/* WARNING: Removing unreachable block (ram,0x0025a40c) */
/* WARNING: Removing unreachable block (ram,0x0025a404) */

undefined8 *
__logx(undefined8 local_res7ef,undefined8 *param_2,undefined8 param_3,undefined8 param_4)

{
  undefined2 local_res7f7;
  
  __extendxftf2(param_3,param_4);
  FUN_00259010();
  __trunctfxf2(&local_res7ef);
  *(undefined2 *)(param_2 + 1) = local_res7f7;
  *param_2 = local_res7ef;
  return param_2;
}

