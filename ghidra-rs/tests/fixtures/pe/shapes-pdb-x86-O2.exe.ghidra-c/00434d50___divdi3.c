
long64 __cdecl __divdi3(long64 param_1,long64 param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  ulong64 uVar4;
  
  uVar2 = (int)param_1._4_4_ >> 0x1f;
  uVar1 = (int)(param_2._4_4_ ^ param_1._4_4_) >> 0x1f;
  uVar3 = (int)param_2._4_4_ >> 0x1f;
  uVar4 = __udivmoddi4(CONCAT44(((param_1._4_4_ ^ uVar2) - uVar2) -
                                (uint)(((uint)param_1 ^ uVar2) < uVar2),
                                ((uint)param_1 ^ uVar2) - uVar2),
                       CONCAT44(((param_2._4_4_ ^ uVar3) - uVar3) -
                                (uint)(((uint)param_2 ^ uVar3) < uVar3),
                                ((uint)param_2 ^ uVar3) - uVar3),(ulong64 *)0x0);
  uVar2 = (uint)uVar4 ^ uVar1;
  return CONCAT44((((uint)(uVar4 >> 0x20) ^ uVar1) - uVar1) - (uint)(uVar2 < uVar1),uVar2 - uVar1);
}

