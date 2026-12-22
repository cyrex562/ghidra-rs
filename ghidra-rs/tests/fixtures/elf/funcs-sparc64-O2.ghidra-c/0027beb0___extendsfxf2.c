
/* WARNING: Removing unreachable block (ram,0x0027beb0) */
/* WARNING: Removing unreachable block (ram,0x0027bf58) */

ulonglong * __extendsfxf2(undefined8 param_1,uint param_2,ulonglong *param_3)

{
  char cVar1;
  uint uVar2;
  longlong lVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ushort uVar7;
  ulonglong uVar6;
  ushort uVar8;
  uint local_res7f3;
  
  uVar4 = (ulonglong)param_2;
  uVar5 = uVar4 & 0xffffffff7fffffff;
  uVar2 = (uint)uVar5;
  if (uVar2 - 0x800000 < 0x7f000000) {
    uVar7 = (short)(uVar5 >> 0x17) + 0x3f80;
    uVar4 = uVar4 << 0x28 | 0x8000000000000000;
  }
  else if (uVar2 < 0x7f800000) {
    if (uVar2 == 0) {
      uVar4 = 0;
      uVar7 = 0;
    }
    else {
      lVar3 = 0;
      local_res7f3 = param_2;
      __clzdi2();
      uVar6 = lVar3 + 0x38U & 0x3f;
      cVar1 = (char)uVar6;
      uVar4 = uVar5 << (cVar1 + 0x28U & 0x3f) | 0x8000000000000000;
      uVar7 = (ushort)(uVar5 >> (0x17U - cVar1 & 0x1f)) ^ 1 | 0x3f81U - (short)uVar6;
      param_2 = local_res7f3;
    }
  }
  else {
    uVar4 = uVar4 << 0x28 | 0x8000000000000000;
    uVar7 = 0x7fff;
  }
  uVar8 = 0x8000;
  if (param_2 < 0x80000000) {
    uVar8 = 0;
  }
  *param_3 = uVar4;
  *(ushort *)(param_3 + 1) = uVar7 | uVar8;
  return param_3;
}

