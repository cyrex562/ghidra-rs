
/* WARNING: Removing unreachable block (ram,0x0027d518) */
/* WARNING: Removing unreachable block (ram,0x0027d53c) */

longlong __divmoddi4(ulonglong param_1,ulonglong param_2,longlong *param_3)

{
  ulonglong uVar1;
  ulonglong uVar2;
  longlong lVar3;
  
  uVar2 = (longlong)(param_2 ^ param_1) >> 0x3f;
  uVar1 = (param_1 ^ (longlong)param_1 >> 0x3f) - ((longlong)param_1 >> 0x3f);
  __udivmoddi4(uVar1,(param_2 ^ (longlong)param_2 >> 0x3f) - ((longlong)param_2 >> 0x3f),0);
  lVar3 = (uVar1 ^ uVar2) - uVar2;
  *param_3 = param_1 - lVar3 * param_2;
  return lVar3;
}

