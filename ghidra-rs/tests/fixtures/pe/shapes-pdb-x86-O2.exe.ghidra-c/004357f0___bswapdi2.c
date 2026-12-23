
ulong64 __cdecl __bswapdi2(ulong64 param_1)

{
  return CONCAT44((uint)param_1 >> 0x18 | ((uint)param_1 & 0xff0000) >> 8 |
                  ((uint)param_1 & 0xff00) << 8 | (uint)param_1 << 0x18,
                  param_1._4_4_ >> 0x18 | (param_1._4_4_ & 0xff0000) >> 8 |
                  (param_1._4_4_ & 0xff00) << 8 | param_1._4_4_ << 0x18);
}

