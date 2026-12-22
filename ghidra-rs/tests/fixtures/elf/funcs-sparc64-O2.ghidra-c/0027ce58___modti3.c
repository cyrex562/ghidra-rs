
/* WARNING: Removing unreachable block (ram,0x0027ce58) */
/* WARNING: Removing unreachable block (ram,0x0027ceb4) */

longlong __modti3(ulonglong local_res7ef,longlong param_2,longlong param_3,longlong param_4,
                 longlong param_5)

{
  longlong lVar1;
  longlong lVar2;
  ulonglong uVar3;
  
  lVar1 = param_3;
  if (param_2 < 0) {
    lVar1 = -param_3;
  }
  uVar3 = param_2 >> 0x3f;
  if (param_2 < 0) {
    param_2 = -(param_2 + (ulonglong)(param_3 != 0));
  }
  lVar2 = param_5;
  if (param_4 < 0) {
    lVar2 = -param_5;
  }
  if (param_4 < 0) {
    param_4 = -(param_4 + (ulonglong)(param_5 != 0));
  }
  FUN_0027c8c8(param_2,lVar1,param_4,lVar2,&local_res7ef);
  return ((local_res7ef ^ uVar3) - uVar3) -
         (ulonglong)((*(ulonglong *)((ulonglong)&local_res7ef | 8) ^ uVar3) < uVar3);
}

