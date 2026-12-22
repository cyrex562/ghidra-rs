
/* WARNING: Removing unreachable block (ram,0x0047553c) */
/* WARNING: Removing unreachable block (ram,0x00475510) */
/* WARNING: Removing unreachable block (ram,0x0047551c) */
/* WARNING: Removing unreachable block (ram,0x0047559c) */

longlong * _Qp_uxtoq(longlong *param_1,ulonglong param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  if (param_2 == 0) {
    *param_1 = 0;
    param_1[1] = 0;
    return param_1;
  }
  uVar1 = param_2;
  __clzdi2();
  uVar2 = 0;
  __ashlti3(0,param_2,0x70 - (uVar1 ^ 0x3f) & 0x7f);
  *param_1 = ((uVar1 ^ 0x3f) << 0x30) + (uVar2 ^ 0x1000000000000) + 0x3fff000000000000;
  param_1[1] = param_2;
  return param_1;
}

