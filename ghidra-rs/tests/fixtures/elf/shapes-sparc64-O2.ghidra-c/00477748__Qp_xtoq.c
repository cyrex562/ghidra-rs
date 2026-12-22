
/* WARNING: Removing unreachable block (ram,0x0047779c) */
/* WARNING: Removing unreachable block (ram,0x00477748) */
/* WARNING: Removing unreachable block (ram,0x0047777c) */
/* WARNING: Removing unreachable block (ram,0x004777f8) */

ulonglong * _Qp_xtoq(ulonglong *param_1,ulonglong param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  if (param_2 == 0) {
    *param_1 = 0;
    param_1[1] = 0;
    return param_1;
  }
  uVar3 = (param_2 ^ (longlong)param_2 >> 0x3f) - ((longlong)param_2 >> 0x3f);
  uVar1 = uVar3;
  __clzdi2();
  uVar2 = 0;
  __ashlti3(0,uVar3,0x70 - (uVar1 ^ 0x3f) & 0x7f);
  *param_1 = ((uVar1 ^ 0x3f) << 0x30) + (uVar2 ^ 0x1000000000000) + 0x3fff000000000000 |
             param_2 & 0x8000000000000000;
  param_1[1] = uVar3;
  return param_1;
}

