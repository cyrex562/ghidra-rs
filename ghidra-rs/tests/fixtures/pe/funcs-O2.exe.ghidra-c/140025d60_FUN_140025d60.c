
ulonglong FUN_140025d60(ulonglong *param_1)

{
  ulonglong uVar1;
  uint uVar2;
  ulonglong uVar3;
  byte bVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  
  uVar1 = *param_1;
  uVar5 = param_1[1] & 0x7fffffffffffffff;
  if (uVar5 + 0xc07f000000000000 < uVar5 + 0xbf81000000000000) {
    uVar3 = uVar5 >> 0x19;
    uVar5 = (ulonglong)((uint)uVar5 & 0x1ffffff);
    if (uVar5 < 0x1000001 && (ulonglong)(uVar1 != 0) <= 0x1000000 - uVar5) {
      if (uVar5 == 0x1000000 && uVar1 == 0) {
        uVar3 = (ulonglong)((uint)uVar3 & 1);
      }
    }
    else {
      uVar3 = (ulonglong)((uint)uVar3 + 0x40000001);
    }
  }
  else {
    uVar3 = (0x7fff000000000000 - uVar5) - (ulonglong)(uVar1 != 0);
    if ((uVar5 < 0x7fff000000000001 && (ulonglong)(uVar1 != 0) <= 0x7fff000000000000 - uVar5) &&
       (uVar2 = (uint)(ushort)(uVar5 >> 0x30), uVar2 < 0x407f)) {
      uVar2 = 0x3f81 - uVar2;
      uVar3 = (ulonglong)uVar2;
      if (uVar2 < 0x71) {
        uVar3 = param_1[1] & 0xffffffffffff | 0x1000000000000;
        bVar4 = (char)(uVar5 >> 0x30) - 1;
        uVar8 = uVar1 << (bVar4 & 0x3f);
        uVar9 = uVar8;
        uVar5 = uVar3 << (bVar4 & 0x3f) | uVar1 >> 0x40 - (bVar4 & 0x3f);
        if ((bVar4 & 0x40) != 0) {
          uVar9 = 0;
          uVar5 = uVar8;
        }
        bVar4 = (byte)uVar2 & 0x3f;
        uVar6 = uVar3 >> ((byte)uVar2 & 0x3f);
        uVar8 = uVar6;
        uVar1 = uVar1 >> bVar4 | uVar3 << 0x40 - bVar4;
        if ((uVar2 & 0x40) != 0) {
          uVar8 = 0;
          uVar1 = uVar6;
        }
        uVar7 = (ulonglong)((uint)uVar8 & 0x1ffffff);
        uVar6 = (ulonglong)(uVar1 == 0 && (uVar9 == 0 && uVar5 == 0));
        uVar3 = (uVar7 - 0x1000000) - uVar6;
        if ((uVar7 < 0x1000000 || uVar7 - 0x1000000 < uVar6) &&
           ((uVar1 == 0 && (uVar9 == 0 && uVar5 == 0)) && uVar7 == 0x1000000)) {
          uVar2 = (uint)(uVar8 >> 0x19);
          uVar3 = (ulonglong)((uVar2 & 1) + uVar2);
        }
      }
    }
  }
  return uVar3;
}

