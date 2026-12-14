
void roundq(compiler_rt_f128__struct_0_Abi__struct_1 x)

{
  undefined4 *puVar1;
  undefined4 local_20;
  undefined4 local_1c;
  undefined4 local_18;
  undefined4 local_14;
  
  puVar1 = (undefined4 *)x.lo;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  round_f128();
  puVar1[2] = local_18;
  puVar1[3] = local_14;
  *puVar1 = local_20;
  puVar1[1] = local_1c;
  return;
}

