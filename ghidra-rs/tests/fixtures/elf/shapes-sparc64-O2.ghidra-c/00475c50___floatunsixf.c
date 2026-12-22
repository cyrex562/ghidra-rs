
/* WARNING: Removing unreachable block (ram,0x00475c50) */
/* WARNING: Removing unreachable block (ram,0x00475c60) */
/* WARNING: Removing unreachable block (ram,0x00475cd8) */

ulonglong * __floatunsixf(ulonglong *param_1,uint param_2)

{
  ushort uVar1;
  
  if (param_2 == 0) {
    *(undefined2 *)(param_1 + 1) = 0;
    *param_1 = 0;
    return param_1;
  }
  uVar1 = 0;
  __clzdi2();
  *(ushort *)(param_1 + 1) =
       (uVar1 ^ 0x1f) + (short)((param_2 >> 1) >> ((((byte)uVar1 | 0x20) ^ 0x3f) & 0x3f)) + 0x3fff;
  *param_1 = (ulonglong)param_2 << ((byte)uVar1 & 0x3f | 0x20) | 0x8000000000000000;
  return param_1;
}

