
/* WARNING: Removing unreachable block (ram,0x0027de9c) */
/* WARNING: Removing unreachable block (ram,0x0027ded0) */

ulonglong __bswapsi2(ulonglong param_1)

{
  return (param_1 & 0xff) << 0x18 | (param_1 & 0xff00) << 8 |
         (param_1 & 0xffffffff) >> 8 & 0xff00 | (param_1 & 0xffffffff) >> 0x18;
}

