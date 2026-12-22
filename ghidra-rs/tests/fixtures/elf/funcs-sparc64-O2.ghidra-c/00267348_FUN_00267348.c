
/* WARNING: Removing unreachable block (ram,0x002673cc) */
/* WARNING: Removing unreachable block (ram,0x00267348) */
/* WARNING: Removing unreachable block (ram,0x0026734c) */

ulonglong FUN_00267348(undefined8 param_1,ulonglong param_2,longlong param_3)

{
  int iVar1;
  uint uVar4;
  longlong lVar2;
  ulonglong uVar3;
  ulonglong uVar5;
  longlong lVar6;
  int iVar7;
  float fVar8;
  
  fVar8 = (float)((ulonglong)param_1 >> 0x20);
  __gnu_h2f_ieee(param_2 & 0xffffffff);
  if (((char)(NAN(fVar8) * '\x03') == '\x03') || (0x7bff < ((uint)param_2 & 0x7fff))) {
    return param_2;
  }
  uVar5 = (param_2 & 0xffffffff) >> 10 & 0x1f;
  uVar4 = (uint)param_3;
  if ((int)uVar5 == 0) {
    if ((param_2 & 0x7fff) == 0) {
      uVar5 = 0x10;
    }
    else {
      uVar5 = param_2 << 0x31;
      __clzdi2();
    }
    uVar5 = 5 - (uVar5 & 0xffffffff0000ffff);
  }
  iVar1 = (int)uVar5;
  if (uVar4 < 0x80000000) {
    if (0x1e - iVar1 < (int)uVar4) {
      return param_2 & 0xffff8000 | 0x7c00;
    }
    if ((int)(uVar5 + param_3) < 1) {
      return param_2 << ((byte)param_3 & 0x1f) | param_2 & 0x8000;
    }
    if (iVar1 < 1) {
      return param_2 << (1U - (char)uVar5 & 0x1f) & 0x3ff | (uVar5 + param_3) * 0x400 |
             param_2 & 0x8000;
    }
  }
  else if (uVar4 + iVar1 == 0 || (int)uVar4 < -iVar1) {
    if ((int)uVar4 < -10 - iVar1) {
      return param_2 & 0x8000;
    }
    lVar2 = 1 - (param_3 + uVar5);
    if ((int)-param_3 < (int)lVar2) {
      lVar2 = -param_3;
    }
    if ((param_2 & 0xffff) == 0) {
      iVar7 = 0x10;
    }
    else {
      uVar5 = param_2 - 1 & ~param_2;
      uVar5 = uVar5 - ((uVar5 & 0xffffffff) >> 1 & 0x5555);
      uVar5 = (uVar5 & 0x3333) + ((uVar5 & 0xffffffff) >> 2 & 0x3333);
      lVar6 = uVar5 + (uVar5 >> 4);
      iVar7 = ((uint)lVar6 & 0xf) + ((uint)((ulonglong)lVar6 >> 8) & 0xf);
    }
    uVar5 = 0;
    uVar3 = lVar2 - 1U & 0xf;
    if (0 < iVar1) {
      uVar5 = 0x400;
    }
    return (((uVar5 | param_2 & 0x3ff) >> (sbyte)uVar3) + 1 & 0xffffffff) >> 1 &
           ~(ulonglong)(iVar7 == (int)uVar3) | param_2 & 0xffff8000;
  }
  return param_3 * 0x400 + param_2;
}

