
/* WARNING: Removing unreachable block (ram,0x0024d03c) */
/* WARNING: Removing unreachable block (ram,0x0024d050) */

undefined8 *
sincosf128(undefined8 local_res7ef,undefined8 param_2,undefined8 param_3,undefined8 param_4,
          undefined8 param_5,undefined8 *param_6,undefined8 *param_7)

{
  undefined8 *puVar1;
  undefined8 local_res7df [2];
  undefined8 local_res7f7;
  
  FUN_0024aa30(param_2,param_3,param_2,param_3,local_res7df);
  puVar1 = (undefined8 *)((ulonglong)local_res7df | 8);
  param_6[1] = *puVar1;
  *param_6 = local_res7df[0];
  param_7[1] = local_res7f7;
  *param_7 = local_res7ef;
  return puVar1;
}

