
long shifts(int param_1,uint param_2,uint param_3)

{
  ulong uVar1;
  
  gp = &__global_pointer_;
  uVar1 = (ulong)param_3;
  return (long)(int)((param_1 >> (uVar1 & 0x1f)) + (param_2 >> (uVar1 & 0x1f)) + param_1 * 8 +
                    (param_2 << (uVar1 & 7)));
}

