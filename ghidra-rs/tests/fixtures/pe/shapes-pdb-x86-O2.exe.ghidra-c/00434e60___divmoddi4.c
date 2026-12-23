
long64 __cdecl __divmoddi4(long64 param_1,long64 param_2,long64 *param_3)

{
  longlong lVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  ulong64 uVar6;
  
  uVar2 = (int)param_1._4_4_ >> 0x1f;
  uVar5 = (int)(param_2._4_4_ ^ param_1._4_4_) >> 0x1f;
  uVar3 = (int)param_2._4_4_ >> 0x1f;
  uVar6 = __udivmoddi4(CONCAT44(((param_1._4_4_ ^ uVar2) - uVar2) -
                                (uint)(((uint)param_1 ^ uVar2) < uVar2),
                                ((uint)param_1 ^ uVar2) - uVar2),
                       CONCAT44(((param_2._4_4_ ^ uVar3) - uVar3) -
                                (uint)(((uint)param_2 ^ uVar3) < uVar3),
                                ((uint)param_2 ^ uVar3) - uVar3),(ulong64 *)0x0);
  uVar2 = (uint)uVar6 ^ uVar5;
  uVar3 = uVar2 - uVar5;
  iVar4 = (((uint)(uVar6 >> 0x20) ^ uVar5) - uVar5) - (uint)(uVar2 < uVar5);
  lVar1 = (ulonglong)uVar3 * (param_2 & 0xffffffffU);
  *param_3 = param_1 - CONCAT44((uint)param_2 * iVar4 +
                                (int)((ulonglong)lVar1 >> 0x20) + param_2._4_4_ * uVar3,(int)lVar1);
  return CONCAT44(iVar4,uVar3);
}

