
/* WARNING: Removing unreachable block (ram,0x00276cc8) */
/* WARNING: Removing unreachable block (ram,0x00276d68) */
/* WARNING: Removing unreachable block (ram,0x00276d18) */

ulonglong _Qp_qtoui(ulonglong *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  uint uVar3;
  
  uVar2 = *param_1;
  uVar1 = 0;
  if (-1 < (longlong)uVar2) {
    uVar3 = (ushort)(uVar2 >> 0x30) & 0x7fff;
    if (0x3ffe < uVar3) {
      if (0xffffffdf < uVar3 - 0x401f) {
        uVar1 = param_1[1];
        __lshrti3(uVar2 & 0xffffffffffff | 0x1000000000000,uVar1,0x6f - (uVar2 >> 0x30) & 0x7f);
        return uVar1 & 0xffffffff;
      }
      uVar1 = 0xffffffffffffffff;
    }
  }
  return uVar1 & 0xffffffff;
}

