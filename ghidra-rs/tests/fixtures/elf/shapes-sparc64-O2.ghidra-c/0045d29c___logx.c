
/* WARNING: Removing unreachable block (ram,0x0045d2c0) */
/* WARNING: Removing unreachable block (ram,0x0045d29c) */
/* WARNING: Removing unreachable block (ram,0x0045d2ac) */
/* WARNING: Removing unreachable block (ram,0x0045d2a4) */

undefined8 *
__logx(undefined8 local_res7ef,undefined8 *param_2,undefined8 param_3,undefined8 param_4)

{
  undefined2 local_res7f7;
  
  __extendxftf2(param_3,param_4);
  FUN_0045beb0();
  __trunctfxf2(&local_res7ef);
  *(undefined2 *)(param_2 + 1) = local_res7f7;
  *param_2 = local_res7ef;
  return param_2;
}

