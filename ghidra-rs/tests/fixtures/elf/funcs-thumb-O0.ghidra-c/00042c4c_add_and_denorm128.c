
/* WARNING: Type propagation algorithm not settling */

void add_and_denorm128(f128 a,f128 b,i32 scale)

{
  undefined8 local_38;
  undefined8 uStack_30;
  
                    /* Unresolved local var: compiler_rt.fma.dd128 sum@[???] */
  dd_add128(a,b);
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 bInt@[???] */
  ldexp__func_48(a,(i32)&local_38);
  *(undefined8 *)scale = local_38;
  *(undefined8 *)(scale + 8) = uStack_30;
  return;
}

