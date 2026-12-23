
uint __cdecl flags_pack(int param_1,int param_2,int param_3)

{
  return (param_3 & 0xfffU) << 4 | (param_1 & 1U) + (param_2 & 7U) * 2;
}

