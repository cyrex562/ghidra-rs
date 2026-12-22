
/* WARNING: Removing unreachable block (ram,0x0027c228) */
/* WARNING: Removing unreachable block (ram,0x0027c2cc) */

ulonglong * __extendhfxf2(ulonglong *param_1,ulonglong param_2)

{
  char cVar1;
  uint uVar2;
  longlong lVar3;
  ushort uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  uVar2 = (uint)param_2 & 0x7fff;
  if ((uVar2 - 0x400 & 0xffff) < 0x7800) {
    uVar4 = (short)((param_2 & 0x7fff) >> 10) + 0x3ff0;
    uVar5 = param_2 << 0x35 | 0x8000000000000000;
  }
  else if (uVar2 < 0x7c00) {
    if ((param_2 & 0x7fff) == 0) {
      uVar5 = 0;
      uVar4 = 0;
    }
    else {
      lVar3 = 0;
      __clzdi2();
      uVar6 = lVar3 + 0x1bU & 0x1f;
      cVar1 = (char)uVar6;
      uVar5 = (param_2 & 0x7fff) << (cVar1 + 0x35U & 0x3f) | 0x8000000000000000;
      uVar4 = (ushort)((param_2 & 0x7fff) >> (10U - cVar1 & 0x1f)) ^ 1 | 0x3ff1U - (short)uVar6;
    }
  }
  else {
    uVar5 = param_2 << 0x35 | 0x8000000000000000;
    uVar4 = 0x7fff;
  }
  *param_1 = uVar5;
  *(ushort *)(param_1 + 1) = uVar4 | (ushort)param_2 & 0x8000;
  return param_1;
}

