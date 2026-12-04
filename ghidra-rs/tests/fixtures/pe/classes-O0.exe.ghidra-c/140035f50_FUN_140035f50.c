
ulonglong FUN_140035f50(ulonglong *param_1)

{
  ushort uVar1;
  byte bVar2;
  ushort uVar3;
  ushort uVar4;
  ushort uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong in_XMM0_Qa;
  
  uVar7 = *param_1;
  uVar1 = (ushort)param_1[1];
  uVar3 = uVar1 & 0x7fff;
  uVar6 = uVar7 & 0x7fffffffffffffff;
  if ((ushort)(uVar3 + 0xc00f) < (ushort)(uVar3 + 0xbff1)) {
    uVar3 = (ushort)(uVar6 >> 0x30);
    if (0x10000000000000 < (uVar7 & 0x1fffffffffffff)) {
      uVar4 = (uVar1 * 0x400 | uVar3 >> 5) + 0x4001;
      goto LAB_14003605e;
    }
    uVar4 = uVar1 * 0x400 + 0x4000 + (uVar3 >> 5);
    if ((uVar7 & 0x1fffffffffffff) != 0x10000000000000) goto LAB_14003605e;
    uVar5 = uVar3 >> 5 & 1;
  }
  else {
    if (uVar6 != 0 && uVar3 == 0x7fff) {
      uVar4 = (ushort)(uVar7 >> 0x35) | 0x7e00;
      goto LAB_14003605e;
    }
    uVar4 = 0x7c00;
    if (0x400e < uVar3) goto LAB_14003605e;
    if (uVar3 < 0x3fb1) {
      uVar4 = 0;
      goto LAB_14003605e;
    }
    bVar2 = 0x30 - (char)param_1[1];
    uVar7 = uVar6 >> (bVar2 & 0x3f);
    uVar3 = (ushort)(uVar7 >> 0x30);
    uVar4 = uVar3 >> 5;
    uVar7 = uVar7 & 0x1fffffffffffff | (ulonglong)(uVar6 << (bVar2 & 0x3f) != 0);
    uVar5 = uVar3 >> 5;
    if (0x10000000000000 < uVar7) {
      uVar4 = (uVar3 >> 5) + 1;
      goto LAB_14003605e;
    }
    if (uVar7 != 0x10000000000000) goto LAB_14003605e;
    uVar4 = uVar5 & 1;
  }
  uVar4 = uVar4 + uVar5;
LAB_14003605e:
  return in_XMM0_Qa & 0xffffffffffff0000 | (ulonglong)(uVar4 | uVar1 & 0x8000);
}

