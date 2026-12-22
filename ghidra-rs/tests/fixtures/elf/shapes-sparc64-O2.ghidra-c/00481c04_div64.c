
/* WARNING: Removing unreachable block (ram,0x00481c04) */
/* WARNING: Removing unreachable block (ram,0x00481c14) */
/* WARNING: Removing unreachable block (ram,0x00481c1c) */

longlong div64(longlong param_1,longlong param_2)

{
  if (param_2 == 0) {
    return 0;
  }
  return param_1 / param_2;
}

