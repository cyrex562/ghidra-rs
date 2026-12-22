
/* WARNING: Removing unreachable block (ram,0x0024a9b4) */
/* WARNING: Removing unreachable block (ram,0x0024a9d0) */
/* WARNING: Removing unreachable block (ram,0x0024a9a0) */
/* WARNING: Removing unreachable block (ram,0x0024a9c4) */
/* WARNING: Removing unreachable block (ram,0x0024a9a4) */

undefined4 * __sincosh(undefined4 param_1,undefined2 *param_2,undefined2 *param_3)

{
  undefined4 *puVar1;
  undefined4 *puVar2;
  undefined4 local_res7f3;
  undefined4 local_res7f7;
  undefined4 local_res7fb;
  
  __gnu_h2f_ieee(param_1);
  puVar1 = &local_res7f7;
  FUN_0024c770();
  local_res7f3 = local_res7fb;
  __gnu_f2h_ieee(local_res7f7);
  puVar2 = puVar1;
  __gnu_f2h_ieee(local_res7f3);
  *param_2 = (short)puVar1;
  *param_3 = (short)puVar2;
  return puVar1;
}

