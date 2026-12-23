
long64 __cdecl __unordxf2(float10 *param_1,float10 *param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar1 = (ulonglong)(*(ushort *)((longlong)param_1 + 8) & 0x7fff);
  uVar2 = (ulonglong)(*(uint *)((longlong)param_2 + 8) & 0x7fff);
  return (ulonglong)
         ((0x7fff < uVar2 ||
          0x7fff - uVar2 < (ulonglong)(0x8000000000000000 < *(ulonglong *)param_2)) ||
         (0x7fff < uVar1 || 0x7fff - uVar1 < (ulonglong)(0x8000000000000000 < *(ulonglong *)param_1)
         ));
}

