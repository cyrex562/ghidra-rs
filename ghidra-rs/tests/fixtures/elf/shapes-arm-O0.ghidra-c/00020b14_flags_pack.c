
/* WARNING: Removing unreachable block (ram,0x00020bc8) */

int flags_pack(uint param_1,uint param_2,uint param_3)

{
  return (param_1 & 1 | (param_2 & 7) << 1) + (param_3 & 0xfff) * 0x10;
}

