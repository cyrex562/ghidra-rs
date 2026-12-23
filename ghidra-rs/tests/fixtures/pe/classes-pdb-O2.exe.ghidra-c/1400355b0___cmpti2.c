
int __cdecl __cmpti2(ulong128 *param_1,ulong128 *param_2)

{
  longlong lVar1;
  longlong lVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  lVar1 = *(longlong *)((longlong)param_1 + 8);
  lVar2 = *(longlong *)((longlong)param_2 + 8);
  uVar3 = (ulonglong)((ulonglong)*param_1 < (ulonglong)*param_2);
  uVar4 = (ulonglong)((ulonglong)*param_2 < (ulonglong)*param_1);
  return (char)(((SBORROW8(lVar2,lVar1) != SBORROW8(lVar2 - lVar1,uVar4)) !=
                (longlong)((lVar2 - lVar1) - uVar4) < 0) -
               ((SBORROW8(lVar1,lVar2) != SBORROW8(lVar1 - lVar2,uVar3)) !=
               (longlong)((lVar1 - lVar2) - uVar3) < 0)) + 1;
}

