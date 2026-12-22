
ulong flags_pack(ulong param_1,ulong param_2,ulong param_3)

{
  return (param_3 & 0xfff) << 4 | (param_2 & 7) << 1 | param_1 & 1;
}

