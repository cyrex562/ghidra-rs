
uint __cdecl union_swap(uint param_1)

{
                    /* 0x1070  38  union_swap */
  return param_1 >> 0x18 | (param_1 & 0xff0000) >> 8 | (param_1 & 0xff00) << 8 | param_1 << 0x18;
}

