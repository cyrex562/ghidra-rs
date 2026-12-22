
/* WARNING: Removing unreachable block (ram,0x0047ff64) */
/* WARNING: Removing unreachable block (ram,0x0047fed0) */
/* WARNING: Removing unreachable block (ram,0x0047ff24) */

longlong __divmodti4(ulonglong param_1,ulonglong param_2,ulonglong param_3,longlong param_4,
                    longlong *param_5)

{
  ulonglong uVar1;
  ulonglong uVar2;
  longlong lVar3;
  ulonglong uVar4;
  longlong lVar5;
  
  uVar4 = param_2;
  if ((longlong)param_1 < 0) {
    uVar4 = -param_2;
  }
  uVar2 = param_1;
  if ((longlong)param_1 < 0) {
    uVar2 = -(param_1 + (param_2 != 0));
  }
  lVar3 = param_4;
  if ((longlong)param_3 < 0) {
    lVar3 = -param_4;
  }
  uVar1 = param_3;
  if ((longlong)param_3 < 0) {
    uVar1 = -(param_3 + (param_4 != 0));
  }
  FUN_0047f768(uVar2,uVar4,uVar1,lVar3,0);
  uVar1 = (longlong)(param_3 ^ param_1) >> 0x3f;
  lVar5 = ((uVar2 ^ uVar1) - uVar1) - (ulonglong)((uVar4 ^ uVar1) < uVar1);
  uVar1 = (uVar4 ^ uVar1) - uVar1;
  lVar3 = lVar5;
  __multi3(lVar5,uVar1,param_3,param_4);
  param_5[1] = param_2 - uVar1;
  *param_5 = (param_1 - lVar3) - (ulonglong)(param_2 < uVar1);
  return lVar5;
}

