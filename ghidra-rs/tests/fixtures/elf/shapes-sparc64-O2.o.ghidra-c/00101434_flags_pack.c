
/* WARNING: Removing unreachable block (ram,0x00101434) */
/* WARNING: Removing unreachable block (ram,0x00101460) */

ulonglong flags_pack(ulonglong param_1,ulonglong param_2,ulonglong param_3)

{
  return (param_2 & 7) << 1 | param_1 & 1 | (param_3 & 0xfff) << 4;
}

