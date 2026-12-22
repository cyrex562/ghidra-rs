
/* WARNING: Removing unreachable block (ram,0x0047488c) */
/* WARNING: Removing unreachable block (ram,0x004748f8) */

bool __unorddf2(ulonglong param_1,ulonglong param_2)

{
  return 0x7ff0000000000000 < (param_1 & 0x7fffffffffffffff) ||
         0x7ff0000000000000 < (param_2 & 0x7fffffffffffffff);
}

