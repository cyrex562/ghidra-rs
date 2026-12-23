
int __cdecl __ucmpti2(ulong128 *param_1,ulong128 *param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar1 = *(ulonglong *)((longlong)param_1 + 8);
  uVar2 = *(ulonglong *)((longlong)param_2 + 8);
  return (char)((uVar2 < uVar1 ||
                uVar2 - uVar1 < (ulonglong)((ulonglong)*param_2 < (ulonglong)*param_1)) -
               (uVar1 < uVar2 ||
               uVar1 - uVar2 < (ulonglong)((ulonglong)*param_1 < (ulonglong)*param_2))) + 1;
}

