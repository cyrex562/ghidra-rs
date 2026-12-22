
/* WARNING: Removing unreachable block (ram,0x00270a80) */
/* WARNING: Removing unreachable block (ram,0x00270aa4) */

undefined8 *
__addxf3(undefined8 local_res7ef,undefined8 *param_2,undefined8 param_3,undefined2 param_4)

{
  undefined8 local_res7cf;
  undefined2 local_res7d7;
  undefined8 local_res7df;
  undefined2 local_res7e7;
  undefined2 local_res7f7;
  undefined8 in_stack_000008c7;
  undefined2 in_stack_000008d5;
  
  local_res7df = in_stack_000008c7;
  local_res7e7 = in_stack_000008d5;
  local_res7cf = param_3;
  local_res7d7 = param_4;
  FUN_0026fcc4(&local_res7ef,&local_res7cf,&local_res7df);
  *(undefined2 *)(param_2 + 1) = local_res7f7;
  *param_2 = local_res7ef;
  return param_2;
}

