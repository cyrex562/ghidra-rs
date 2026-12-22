
/* WARNING: Removing unreachable block (ram,0x00480e3c) */
/* WARNING: Removing unreachable block (ram,0x00480ea4) */

ulonglong __bswapdi2(ulonglong param_1)

{
  return param_1 << 0x38 | (param_1 & 0xff00) << 0x28 |
         (param_1 & 0xff0000) << 0x18 | (param_1 & 0xff000000) << 8 |
         param_1 >> 8 & 0xff000000 | param_1 >> 0x18 & 0xff0000 |
         param_1 >> 0x28 & 0xff00 | param_1 >> 0x38;
}

