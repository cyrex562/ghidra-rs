
/* WARNING: Removing unreachable block (ram,0x002749bc) */
/* WARNING: Removing unreachable block (ram,0x00274960) */
/* WARNING: Removing unreachable block (ram,0x002749a0) */
/* WARNING: Removing unreachable block (ram,0x00274a18) */

ulonglong * _Qp_itoq(ulonglong *param_1,uint param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  if (param_2 == 0) {
    *param_1 = 0;
    param_1[1] = 0;
    return param_1;
  }
  uVar4 = 0;
  if ((int)param_2 < 0) {
    uVar4 = 0x8000000000000000;
  }
  uVar1 = 0;
  __clzdi2();
  uVar3 = (ulonglong)((param_2 ^ (int)param_2 >> 0x1f) - ((int)param_2 >> 0x1f));
  uVar2 = 0;
  __ashlti3(0,uVar3,0x70 - (uVar1 ^ 0x1f) & 0xffffffff);
  *param_1 = ((uVar1 ^ 0x1f) << 0x30) + (uVar2 ^ 0x1000000000000) + 0x3fff000000000000 | uVar4;
  param_1[1] = uVar3;
  return param_1;
}

