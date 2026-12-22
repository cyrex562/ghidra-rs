
/* WARNING: Removing unreachable block (ram,0x0010109c) */
/* WARNING: Removing unreachable block (ram,0x001010d0) */

ulonglong union_swap(ulonglong param_1)

{
  return (param_1 & 0xff) << 0x18 | (param_1 & 0xff00) << 8 |
         (param_1 & 0xffffffff) >> 8 & 0xff00 | (param_1 & 0xffffffff) >> 0x18;
}

