
/* WARNING: Removing unreachable block (ram,0x00278d64) */
/* WARNING: Removing unreachable block (ram,0x00278c98) */
/* WARNING: Removing unreachable block (ram,0x00278d7c) */
/* WARNING: Removing unreachable block (ram,0x00278d0c) */

ulonglong __fixtfti(ulonglong param_1,longlong param_2)

{
  ulonglong uVar1;
  longlong lVar2;
  ulonglong uVar3;
  uint uVar4;
  undefined1 local_res7ef;
  
  uVar4 = (ushort)(param_1 >> 0x30) & 0x7fff;
  *(longlong *)((ulonglong)&local_res7ef | 8) = param_2;
  uVar3 = 0;
  if (0x3ffe < uVar4) {
    if (uVar4 - 0x407e < 0xffffff81) {
      return (longlong)param_1 >> 0x3f ^ 0x7fffffffffffffff;
    }
    lVar2 = *(longlong *)((ulonglong)&local_res7ef | 8);
    uVar1 = param_1 & 0xffffffffffff | 0x1000000000000;
    _local_res7ef = param_1;
    if (uVar4 < 0x406f) {
      __lshrti3(uVar1,lVar2,0x6f - (param_1 >> 0x30) & 0x7f);
    }
    else {
      __ashlti3(uVar1,lVar2,(param_1 >> 0x30) + 0x11 & 0x7f);
    }
    uVar3 = -(uVar1 + (lVar2 != 0));
    if (-1 < (longlong)param_1) {
      uVar3 = uVar1;
    }
  }
  return uVar3;
}

