
/* WARNING: Removing unreachable block (ram,0x00278db0) */
/* WARNING: Removing unreachable block (ram,0x00278e54) */
/* WARNING: Removing unreachable block (ram,0x00278e0c) */

ulonglong _Qp_qtox(ulonglong *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  
  uVar3 = *param_1;
  uVar4 = (ushort)(uVar3 >> 0x30) & 0x7fff;
  uVar2 = 0;
  if (0x3ffe < uVar4) {
    if (0xffffffc0 < uVar4 - 0x403e) {
      uVar1 = param_1[1];
      __lshrti3(uVar3 & 0xffffffffffff | 0x1000000000000,uVar1,0x6f - (uVar3 >> 0x30) & 0x7f);
      uVar2 = -uVar1;
      if (uVar3 < 0x8000000000000000) {
        uVar2 = uVar1;
      }
      return uVar2;
    }
    uVar2 = (longlong)uVar3 >> 0x3f ^ 0x7fffffffffffffff;
  }
  return uVar2;
}

