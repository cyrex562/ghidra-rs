
ulong flags_pack(ulong param_1,ulong param_2,ulong param_3)

{
  gp = &__global_pointer_;
  return param_1 & 1 | (param_2 & 7) << 1 | (param_3 & 0xfff) << 4;
}

