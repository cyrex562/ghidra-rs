
ulong flags_bump(uint *param_1)

{
  gp = &__global_pointer_;
  *param_1 = *param_1 & 0xffff000f | ((int)((ulong)(long)(int)*param_1 >> 4) + 1U & 0xfff) << 4;
  if (4000 < ((long)(int)*param_1 & 0xffffU) >> 4) {
    *param_1 = *param_1 & 0xfffffffe;
  }
  return ((long)(int)*param_1 & 0xffffU) >> 4;
}

