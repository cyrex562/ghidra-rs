
/* WARNING: Removing unreachable block (ram,0x0047f470) */
/* WARNING: Removing unreachable block (ram,0x0047f484) */

ulonglong __mulodi4(ulonglong param_1,longlong param_2,undefined4 *param_3)

{
  longlong lVar1;
  ulonglong uVar2;
  
  *param_3 = 0;
  lVar1 = (longlong)param_1 >> 0x3f;
  uVar2 = param_1;
  __multi3(lVar1,param_1,param_2 >> 0x3f,param_2);
  if (((0x7fffffffffffffff < param_1) && (param_2 == -0x8000000000000000)) ||
     (lVar1 != (longlong)uVar2 >> 0x3f)) {
    *param_3 = 1;
  }
  return uVar2;
}

