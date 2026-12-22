
/* WARNING: Removing unreachable block (ram,0x004755d0) */
/* WARNING: Removing unreachable block (ram,0x004755a4) */
/* WARNING: Removing unreachable block (ram,0x004755b4) */
/* WARNING: Removing unreachable block (ram,0x00475630) */

longlong * _Qp_uitoq(longlong *param_1,uint param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  if (param_2 == 0) {
    *param_1 = 0;
    param_1[1] = 0;
    return param_1;
  }
  uVar1 = 0;
  __clzdi2();
  uVar3 = (ulonglong)param_2;
  uVar2 = 0;
  __ashlti3(0,uVar3,0x70 - (uVar1 ^ 0x1f) & 0xffffffff);
  *param_1 = ((uVar1 ^ 0x1f) << 0x30) + (uVar2 ^ 0x1000000000000) + 0x3fff000000000000;
  param_1[1] = uVar3;
  return param_1;
}

