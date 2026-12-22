
/* WARNING: Removing unreachable block (ram,0x00477f54) */
/* WARNING: Removing unreachable block (ram,0x00477f84) */
/* WARNING: Removing unreachable block (ram,0x00478000) */

ulonglong * __floatsixf(ulonglong *param_1,uint param_2)

{
  ushort uVar1;
  ushort uVar2;
  uint uVar3;
  
  if (param_2 == 0) {
    *(undefined2 *)(param_1 + 1) = 0;
    *param_1 = 0;
    return param_1;
  }
  uVar2 = 0;
  uVar3 = (param_2 ^ (int)param_2 >> 0x1f) - ((int)param_2 >> 0x1f);
  if ((int)param_2 < 0) {
    uVar2 = 0x8000;
  }
  uVar1 = 0;
  __clzdi2();
  *(ushort *)(param_1 + 1) =
       (uVar1 ^ 0x1f) + (short)((uVar3 >> 1) >> ((((byte)uVar1 | 0x20) ^ 0x3f) & 0x3f)) + 0x3fff |
       uVar2;
  *param_1 = (ulonglong)uVar3 << ((byte)uVar1 & 0x3f | 0x20) | 0x8000000000000000;
  return param_1;
}

