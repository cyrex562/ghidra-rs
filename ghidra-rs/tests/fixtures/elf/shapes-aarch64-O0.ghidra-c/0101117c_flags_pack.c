
/* WARNING: Removing unreachable block (ram,0x01011234) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int flags_pack(uint param_1,uint param_2,uint param_3)

{
  return (param_1 & 1) + (param_2 & 7) * 2 + (param_3 & 0xfff) * 0x10;
}

