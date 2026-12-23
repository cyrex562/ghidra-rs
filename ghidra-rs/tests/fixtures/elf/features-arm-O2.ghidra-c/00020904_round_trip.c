
int round_trip(f32 param_1,undefined4 param_2)

{
  i64 iVar1;
  
  iVar1 = __aeabi_f2lz(param_1);
  return (int)iVar1 +
         (uint)(0.0 < (double)CONCAT44(param_2,param_1)) *
         (int)(longlong)(double)CONCAT44(param_2,param_1) +
         (int)((float)(double)CONCAT44(param_2,param_1) + (float)(double)CONCAT44(param_2,param_1));
}

