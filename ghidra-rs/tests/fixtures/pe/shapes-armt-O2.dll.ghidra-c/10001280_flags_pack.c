
short flags_pack(ushort param_1,ushort param_2,short param_3)

{
                    /* 0x1281  13  flags_pack */
  return (param_1 & 1 | (param_2 & 7) << 1) + param_3 * 0x10;
}

