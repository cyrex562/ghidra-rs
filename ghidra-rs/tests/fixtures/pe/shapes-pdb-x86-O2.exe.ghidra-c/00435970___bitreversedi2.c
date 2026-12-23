
ulong64 __cdecl __bitreversedi2(ulong64 param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = param_1._4_4_ >> 0x18 | (param_1._4_4_ & 0xff0000) >> 8 | (param_1._4_4_ & 0xff00) << 8 |
          param_1._4_4_ << 0x18;
  uVar2 = (uint)param_1 >> 0x18 | ((uint)param_1 & 0xff0000) >> 8 | ((uint)param_1 & 0xff00) << 8 |
          (uint)param_1 << 0x18;
  uVar1 = uVar1 >> 4 & 0xf0f0f0f | (uVar1 & 0xf0f0f0f) << 4;
  uVar1 = (uVar1 >> 2 & 0x33333333) + (uVar1 & 0x33333333) * 4;
  uVar2 = uVar2 >> 4 & 0xf0f0f0f | (uVar2 & 0xf0f0f0f) << 4;
  uVar2 = (uVar2 >> 2 & 0x33333333) + (uVar2 & 0x33333333) * 4;
  return CONCAT44((uVar2 >> 1 & 0x55555555) + (uVar2 & 0x55555555) * 2,
                  (uVar1 >> 1 & 0x55555555) + (uVar1 & 0x55555555) * 2);
}

