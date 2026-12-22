
/* WARNING: Removing unreachable block (ram,0x00480d78) */
/* WARNING: Removing unreachable block (ram,0x00480e34) */

ulonglong __bswapti2(undefined8 param_1,ulonglong param_2)

{
  return param_2 << 0x38 | (param_2 & 0xff00) << 0x28 |
         (param_2 & 0xff0000) << 0x18 | (param_2 & 0xff000000) << 8 |
         param_2 >> 8 & 0xff000000 | param_2 >> 0x18 & 0xff0000 |
         param_2 >> 0x28 & 0xff00 | param_2 >> 0x38;
}

