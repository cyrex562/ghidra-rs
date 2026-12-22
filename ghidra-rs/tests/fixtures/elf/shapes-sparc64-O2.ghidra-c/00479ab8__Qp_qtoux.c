
/* WARNING: Removing unreachable block (ram,0x00479ab8) */
/* WARNING: Removing unreachable block (ram,0x00479b54) */
/* WARNING: Removing unreachable block (ram,0x00479b04) */

ulonglong _Qp_qtoux(ulonglong *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  uint uVar3;
  
  uVar2 = *param_1;
  uVar1 = 0;
  if (-1 < (longlong)uVar2) {
    uVar3 = (ushort)(uVar2 >> 0x30) & 0x7fff;
    if (0x3ffe < uVar3) {
      if (uVar3 - 0x403f < 0xffffffc0) {
        return 0xffffffffffffffff;
      }
      uVar1 = param_1[1];
      __lshrti3(uVar2 & 0xffffffffffff | 0x1000000000000,uVar1,0x6f - (uVar2 >> 0x30) & 0x7f);
    }
  }
  return uVar1;
}

