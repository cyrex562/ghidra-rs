
void log10q(compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  undefined4 *puVar1;
  undefined1 x [16];
  undefined4 local_30;
  undefined4 local_2c;
  undefined4 local_20;
  undefined4 local_1c;
  undefined4 local_18;
  undefined4 local_14;
  
  local_2c = a.hi._4_4_;
  local_30 = (undefined4)a.hi;
  puVar1 = (undefined4 *)a.lo;
  x._0_4_ = &local_20;
  x._4_4_ = &local_30;
  x._8_8_ = a.hi;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  log10_f128((f128)x);
  puVar1[2] = local_18;
  puVar1[3] = local_14;
  *puVar1 = local_20;
  puVar1[1] = local_1c;
  return;
}

