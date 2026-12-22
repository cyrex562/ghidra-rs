
/* WARNING: Removing unreachable block (ram,0x0047eac4) */
/* WARNING: Removing unreachable block (ram,0x0047eb98) */

ulonglong * __extenddfxf2(undefined8 param_1,ulonglong param_2,ulonglong *param_3)

{
  char cVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ushort uVar5;
  ulonglong uVar4;
  ushort uVar6;
  
  uVar2 = param_2 & 0x7fffffffffffffff;
  if (uVar2 + 0xfff0000000000000 < 0x7fe0000000000000) {
    uVar5 = (ushort)(uVar2 >> 0x34) + 0x3c00;
    uVar3 = param_2 << 0xb | 0x8000000000000000;
  }
  else if (uVar2 < 0x7ff0000000000000) {
    if (uVar2 == 0) {
      uVar3 = 0;
      uVar5 = 0;
    }
    else {
      uVar3 = uVar2;
      __clzdi2();
      uVar4 = uVar3 + 0x75 & 0x7f;
      cVar1 = (char)uVar4;
      uVar3 = uVar2 << (cVar1 + 0xbU & 0x3f) | 0x8000000000000000;
      uVar5 = (ushort)(uVar2 >> (0x34U - cVar1 & 0x3f)) ^ 1 | 0x3c01U - (short)uVar4;
    }
  }
  else {
    uVar3 = param_2 << 0xb | 0x8000000000000000;
    uVar5 = 0x7fff;
  }
  uVar6 = 0x8000;
  if (param_2 < 0x8000000000000000) {
    uVar6 = 0;
  }
  *param_3 = uVar3;
  *(ushort *)(param_3 + 1) = uVar5 | uVar6;
  return param_3;
}

