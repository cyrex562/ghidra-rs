
/* WARNING: Removing unreachable block (ram,0x00276be8) */
/* WARNING: Removing unreachable block (ram,0x00276b30) */
/* WARNING: Removing unreachable block (ram,0x00276c00) */

ulonglong __fixunstfti(ulonglong param_1,undefined8 param_2)

{
  undefined8 uVar1;
  ulonglong uVar2;
  uint uVar3;
  undefined1 local_res7ef;
  
  *(undefined8 *)((ulonglong)&local_res7ef | 8) = param_2;
  uVar2 = 0;
  if (-1 < (longlong)param_1) {
    uVar3 = (ushort)(param_1 >> 0x30) & 0x7fff;
    if ((0x3ffe < uVar3) && (uVar2 = 0xffffffffffffffff, 0xffffff7f < uVar3 - 0x407f)) {
      uVar1 = *(undefined8 *)((ulonglong)&local_res7ef | 8);
      uVar2 = param_1 & 0xffffffffffff | 0x1000000000000;
      _local_res7ef = param_1;
      if (uVar3 < 0x406f) {
        __lshrti3(uVar2,uVar1,0x6f - (param_1 >> 0x30) & 0x7f);
      }
      else {
        __ashlti3(uVar2,uVar1,(param_1 >> 0x30) + 0x11 & 0x7f);
      }
    }
  }
  return uVar2;
}

