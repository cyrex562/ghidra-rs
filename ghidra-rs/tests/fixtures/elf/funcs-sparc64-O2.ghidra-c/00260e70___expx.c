
/* WARNING: Removing unreachable block (ram,0x00260e94) */
/* WARNING: Removing unreachable block (ram,0x00260e70) */
/* WARNING: Removing unreachable block (ram,0x00260e80) */
/* WARNING: Removing unreachable block (ram,0x00260e78) */

undefined8 *
__expx(undefined8 local_res7ef,undefined8 *param_2,undefined8 param_3,undefined8 param_4)

{
  undefined2 local_res7f7;
  
  __extendxftf2(param_3,param_4);
  FUN_002600e8();
  __trunctfxf2(&local_res7ef);
  *(undefined2 *)(param_2 + 1) = local_res7f7;
  *param_2 = local_res7ef;
  return param_2;
}

