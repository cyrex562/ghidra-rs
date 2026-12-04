
ulonglong FUN_1400358a0(ulonglong *param_1)

{
  ushort uVar1;
  byte bVar2;
  ushort uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  uint uVar7;
  
  uVar6 = *param_1;
  uVar1 = (ushort)param_1[1];
  uVar3 = uVar1 & 0x7fff;
  uVar5 = uVar6 & 0x7fffffffffffffff;
  if ((ushort)(uVar3 + 0xc3ff) < (ushort)(uVar3 + 0xbc01)) {
    uVar5 = uVar5 >> 0xb;
    uVar4 = (ulonglong)uVar1 << 0x34 | uVar5;
    uVar7 = (uint)uVar6 & 0x7ff;
    if (0x400 < uVar7) {
      uVar4 = uVar4 + 0x4000000000000001;
      goto LAB_1400359aa;
    }
    uVar4 = uVar4 + 0x4000000000000000;
    if (uVar7 != 0x400) goto LAB_1400359aa;
  }
  else {
    if (uVar5 != 0 && uVar3 == 0x7fff) {
      uVar4 = uVar6 >> 0xb | 0x7ff8000000000000;
      goto LAB_1400359aa;
    }
    if (0x43fe < uVar3) {
      uVar4 = 0x7ff0000000000000;
      goto LAB_1400359aa;
    }
    if (uVar3 < 0x3bc1) {
      uVar4 = 0;
      goto LAB_1400359aa;
    }
    bVar2 = -(char)param_1[1];
    uVar6 = uVar5 >> (bVar2 & 0x3f);
    uVar4 = uVar6 >> 0xb;
    uVar7 = (uint)uVar6 & 0x7ff | (uint)(uVar5 << (bVar2 & 0x3f) != 0);
    if (0x400 < uVar7) {
      uVar4 = uVar4 + 1;
      goto LAB_1400359aa;
    }
    if (uVar7 != 0x400) goto LAB_1400359aa;
    uVar5 = uVar4 & 0xffffffff;
  }
  uVar4 = uVar4 + ((uint)uVar5 & 1);
LAB_1400359aa:
  return (ulonglong)(uVar1 & 0x8000) << 0x30 | uVar4;
}

