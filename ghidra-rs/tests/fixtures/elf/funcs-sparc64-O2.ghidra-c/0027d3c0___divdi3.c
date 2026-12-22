
/* WARNING: Removing unreachable block (ram,0x0027d3c0) */
/* WARNING: Removing unreachable block (ram,0x0027d3e4) */

longlong __divdi3(ulonglong param_1,ulonglong param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar2 = (longlong)(param_2 ^ param_1) >> 0x3f;
  uVar1 = (param_1 ^ (longlong)param_1 >> 0x3f) - ((longlong)param_1 >> 0x3f);
  __udivmoddi4(uVar1,(param_2 ^ (longlong)param_2 >> 0x3f) - ((longlong)param_2 >> 0x3f),0);
  return (uVar1 ^ uVar2) - uVar2;
}

