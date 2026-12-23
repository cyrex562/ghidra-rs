
long64 __cdecl __muldi3(long64 param_1,long64 param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar2 = ((uint)param_2 & 0xffff) * ((uint)param_1 & 0xffff);
  uVar3 = ((uint)param_2 & 0xffff) * ((uint)param_1 >> 0x10) + (uVar2 >> 0x10);
  uVar1 = ((uint)param_1 & 0xffff) * ((uint)param_2 >> 0x10) + (uVar3 & 0xffff);
  return CONCAT44((uint)param_1 * param_2._4_4_ + (uint)param_2 * param_1._4_4_ +
                  ((uint)param_2 >> 0x10) * ((uint)param_1 >> 0x10) + (uVar3 >> 0x10) +
                  (uVar1 >> 0x10),uVar1 * 0x10000 | uVar2 & 0xffff);
}

