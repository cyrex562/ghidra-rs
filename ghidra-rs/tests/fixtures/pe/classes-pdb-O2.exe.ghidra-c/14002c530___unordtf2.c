
long64 __cdecl __unordtf2(float16 *param_1,float16 *param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar2 = *(ulonglong *)((longlong)param_1 + 8) & 0x7fffffffffffffff;
  uVar1 = *(ulonglong *)((longlong)param_2 + 8) & 0x7fffffffffffffff;
  return (ulonglong)
         ((0x7fff000000000000 < uVar1 ||
          0x7fff000000000000 - uVar1 < (ulonglong)(*(longlong *)param_2 != 0)) ||
         (0x7fff000000000000 < uVar2 ||
         0x7fff000000000000 - uVar2 < (ulonglong)(*(longlong *)param_1 != 0)));
}

