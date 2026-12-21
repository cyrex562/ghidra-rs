
uint __cdecl flags_pack(uint param_1,uint param_2,uint param_3)

{
                    /* 0x1480  13  flags_pack */
  return (param_3 & 0xfff) << 4 | (param_1 & 1) + (param_2 & 7) * 2;
}

