
/* WARNING: Removing unreachable block (ram,0x00481c24) */
/* WARNING: Removing unreachable block (ram,0x00481c3c) */

ulonglong mod64(ulonglong param_1,ulonglong param_2)

{
  if (param_2 != 0) {
    param_1 = param_1 - (param_1 / param_2) * param_2;
  }
  return param_1;
}

