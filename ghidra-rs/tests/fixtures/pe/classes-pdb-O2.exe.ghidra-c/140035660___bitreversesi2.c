
uint __cdecl __bitreversesi2(uint param_1)

{
  uint uVar1;
  
  uVar1 = param_1 >> 0x18 | (param_1 & 0xff0000) >> 8 | (param_1 & 0xff00) << 8 | param_1 << 0x18;
  uVar1 = uVar1 >> 4 & 0xf0f0f0f | (uVar1 & 0xf0f0f0f) << 4;
  uVar1 = (uVar1 >> 2 & 0x33333333) + (uVar1 & 0x33333333) * 4;
  return (uVar1 >> 1 & 0x55555555) + (uVar1 & 0x55555555) * 2;
}

