
double __cdecl __truncxfdf2(float10 *param_1)

{
  ushort uVar1;
  ushort uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  uint uVar6;
  
  uVar5 = *(ulonglong *)param_1;
  uVar1 = *(ushort *)((longlong)param_1 + 8);
  uVar2 = uVar1 & 0x7fff;
  uVar4 = uVar5 & 0x7fffffffffffffff;
  if ((ushort)(uVar2 + 0xc3ff) < (ushort)(uVar2 + 0xbc01)) {
    uVar4 = uVar4 >> 0xb;
    uVar3 = (ulonglong)uVar1 << 0x34 | uVar4;
    uVar6 = (uint)uVar5 & 0x7ff;
    if (0x400 < uVar6) {
      uVar3 = uVar3 + 0x4000000000000001;
      goto LAB_140032f5a;
    }
    uVar3 = uVar3 + 0x4000000000000000;
    if (uVar6 != 0x400) goto LAB_140032f5a;
  }
  else {
    if (uVar4 != 0 && uVar2 == 0x7fff) {
      uVar3 = uVar5 >> 0xb | 0x7ff8000000000000;
      goto LAB_140032f5a;
    }
    if (0x43fe < uVar2) {
      uVar3 = 0x7ff0000000000000;
      goto LAB_140032f5a;
    }
    if (uVar2 < 0x3bc1) {
      uVar3 = 0;
      goto LAB_140032f5a;
    }
    uVar5 = uVar4 >> (-(char)uVar1 & 0x3fU);
    uVar3 = uVar5 >> 0xb;
    uVar6 = (uint)uVar5 & 0x7ff | (uint)(uVar4 << (-(char)uVar1 & 0x3fU) != 0);
    if (0x400 < uVar6) {
      uVar3 = uVar3 + 1;
      goto LAB_140032f5a;
    }
    if (uVar6 != 0x400) goto LAB_140032f5a;
    uVar4 = uVar3 & 0xffffffff;
  }
  uVar3 = uVar3 + ((uint)uVar4 & 1);
LAB_140032f5a:
  return (double)((ulonglong)(uVar1 & 0x8000) << 0x30 | uVar3);
}

