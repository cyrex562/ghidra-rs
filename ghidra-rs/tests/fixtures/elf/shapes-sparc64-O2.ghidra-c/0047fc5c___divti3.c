
/* WARNING: Removing unreachable block (ram,0x0047fc5c) */
/* WARNING: Removing unreachable block (ram,0x0047fcb0) */

longlong __divti3(ulonglong param_1,ulonglong param_2,ulonglong param_3,longlong param_4)

{
  ulonglong uVar1;
  ulonglong uVar2;
  longlong lVar3;
  ulonglong uVar4;
  
  uVar2 = param_2;
  if ((longlong)param_1 < 0) {
    uVar2 = -param_2;
  }
  uVar1 = param_1;
  if ((longlong)param_1 < 0) {
    uVar1 = -(param_1 + (param_2 != 0));
  }
  lVar3 = param_4;
  if ((longlong)param_3 < 0) {
    lVar3 = -param_4;
  }
  uVar4 = param_3;
  if ((longlong)param_3 < 0) {
    uVar4 = -(param_3 + (param_4 != 0));
  }
  FUN_0047f768(uVar1,uVar2,uVar4,lVar3,0);
  uVar4 = (longlong)(param_3 ^ param_1) >> 0x3f;
  return ((uVar1 ^ uVar4) - uVar4) - (ulonglong)((uVar2 ^ uVar4) < uVar4);
}

