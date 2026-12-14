
/* WARNING: Removing unreachable block (ram,0x01002396) */
/* WARNING: Removing unreachable block (ram,0x010023d8) */
/* WARNING: Removing unreachable block (ram,0x010023e8) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint flags_pack(uint param_1,uint param_2,uint param_3)

{
  gp = &__global_pointer_;
  return param_1 & 1 | (param_2 & 7) << 1 | (param_3 & 0xfff) << 4;
}

