
/* WARNING: Removing unreachable block (ram,0x00475be8) */
/* WARNING: Removing unreachable block (ram,0x00475bc8) */
/* WARNING: Removing unreachable block (ram,0x00475bd4) */
/* WARNING: Removing unreachable block (ram,0x00475c48) */

ulonglong * __floatundixf(ulonglong *param_1,ulonglong param_2)

{
  ulonglong uVar1;
  short sVar2;
  
  if (param_2 == 0) {
    *(undefined2 *)(param_1 + 1) = 0;
    *param_1 = 0;
    return param_1;
  }
  uVar1 = param_2;
  __clzdi2();
  sVar2 = 0;
  __ashlti3(0,param_2,uVar1);
  *(ushort *)(param_1 + 1) = sVar2 + 0x3fff + ((ushort)uVar1 ^ 0x3f);
  *param_1 = param_2 | 0x8000000000000000;
  return param_1;
}

