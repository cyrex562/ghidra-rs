
long64 __cdecl __moddi3(long64 param_1,long64 param_2)

{
  uint uVar1;
  uint uVar2;
  uint local_20;
  uint local_1c;
  
  uVar1 = (int)param_1._4_4_ >> 0x1f;
  uVar2 = (int)param_2._4_4_ >> 0x1f;
  __udivmoddi4(CONCAT44(((param_1._4_4_ ^ uVar1) - uVar1) - (uint)(((uint)param_1 ^ uVar1) < uVar1),
                        ((uint)param_1 ^ uVar1) - uVar1),
               CONCAT44(((param_2._4_4_ ^ uVar2) - uVar2) - (uint)(((uint)param_2 ^ uVar2) < uVar2),
                        ((uint)param_2 ^ uVar2) - uVar2),(ulong64 *)&local_20);
  return CONCAT44(((local_1c ^ uVar1) - uVar1) - (uint)((local_20 ^ uVar1) < uVar1),
                  (local_20 ^ uVar1) - uVar1);
}

