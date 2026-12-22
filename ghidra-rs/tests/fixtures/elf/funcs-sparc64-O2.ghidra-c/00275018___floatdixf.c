
/* WARNING: Removing unreachable block (ram,0x0027504c) */
/* WARNING: Removing unreachable block (ram,0x00275018) */
/* WARNING: Removing unreachable block (ram,0x00275038) */
/* WARNING: Removing unreachable block (ram,0x002750ac) */

ulonglong * __floatdixf(ulonglong *param_1,ulonglong param_2)

{
  ulonglong uVar1;
  short sVar2;
  ulonglong uVar3;
  
  if (param_2 == 0) {
    *(undefined2 *)(param_1 + 1) = 0;
    *param_1 = 0;
    return param_1;
  }
  uVar3 = (param_2 ^ (longlong)param_2 >> 0x3f) - ((longlong)param_2 >> 0x3f);
  uVar1 = uVar3;
  __clzdi2();
  sVar2 = 0;
  __ashlti3(0,uVar3,uVar1);
  *(ushort *)(param_1 + 1) =
       sVar2 + ((ushort)uVar1 ^ 0x3f) + 0x3fff | (ushort)((longlong)param_2 >> 0x3f) & 0x8000;
  *param_1 = uVar3 | 0x8000000000000000;
  return param_1;
}

