
/* WARNING: Removing unreachable block (ram,0x0047ece4) */
/* WARNING: Removing unreachable block (ram,0x0047ec24) */
/* WARNING: Removing unreachable block (ram,0x0047ecc8) */

ulonglong * _Qp_stoq(undefined8 param_1,uint param_2,ulonglong *param_3)

{
  uint uVar1;
  longlong lVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  uint local_res7f3;
  
  uVar3 = (ulonglong)param_2 & 0xffffffff7fffffff;
  uVar1 = (uint)uVar3;
  if (uVar1 - 0x800000 < 0x7f000000) {
    uVar4 = uVar3 * 0x2000000 + 0x3f80000000000000;
    uVar3 = 0;
  }
  else {
    if (uVar1 < 0x7f800000) {
      if (uVar1 == 0) {
        uVar4 = 0;
        uVar3 = 0;
        goto LAB_0047ed20;
      }
      lVar2 = 0;
      local_res7f3 = param_2;
      __clzdi2();
      uVar5 = lVar2 + 0x38U & 0x3f;
      uVar4 = 0;
      __ashlti3(0,uVar3,uVar5 + 0x59);
      uVar4 = uVar4 ^ 0x1000000000000;
      uVar5 = 0x3f81 - uVar5 << 0x30;
      param_2 = local_res7f3;
    }
    else {
      uVar4 = uVar3 << 0x19;
      uVar5 = 0x7fff000000000000;
      uVar3 = 0;
    }
    uVar4 = uVar4 | uVar5;
  }
LAB_0047ed20:
  param_3[1] = uVar3;
  *param_3 = uVar4 | ((ulonglong)param_2 & 0x80000000) << 0x20;
  return param_3;
}

