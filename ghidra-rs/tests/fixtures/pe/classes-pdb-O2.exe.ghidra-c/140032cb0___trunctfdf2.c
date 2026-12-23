
double __cdecl __trunctfdf2(float16 *param_1)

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
  
  uVar3 = *(ulonglong *)param_1;
  uVar1 = *(ulonglong *)((longlong)param_1 + 8);
  uVar5 = uVar1 & 0x7fffffffffffffff;
  if (uVar5 + 0xc3ff000000000000 < uVar5 + 0xbc01000000000000) {
    uVar5 = uVar1 << 4 | uVar3 >> 0x3c;
    uVar6 = uVar5 + 0x4000000000000000;
    if ((uVar3 & 0xfffffffffffffff) < 0x800000000000001) {
      if ((uVar3 & 0xfffffffffffffff) == 0x800000000000000) {
        uVar6 = uVar6 + ((uint)uVar5 & 1);
      }
    }
    else {
      uVar6 = uVar5 + 0x4000000000000001;
    }
  }
  else if (uVar5 < 0x7fff000000000001 && (ulonglong)(uVar3 != 0) <= 0x7fff000000000000 - uVar5) {
    uVar2 = (uint)(ushort)(uVar5 >> 0x30);
    if (uVar2 < 0x43ff) {
      uVar2 = 0x3c01 - uVar2;
      if (uVar2 < 0x71) {
        uVar6 = uVar1 & 0xffffffffffff | 0x1000000000000;
        bVar4 = (char)(uVar5 >> 0x30) - 1;
        uVar8 = uVar3 << (bVar4 & 0x3f);
        uVar9 = uVar8;
        uVar5 = uVar6 << (bVar4 & 0x3f) | uVar3 >> 0x40 - (bVar4 & 0x3f);
        if ((bVar4 & 0x40) != 0) {
          uVar9 = 0;
          uVar5 = uVar8;
        }
        bVar4 = (byte)uVar2 & 0x3f;
        uVar7 = uVar6 >> ((byte)uVar2 & 0x3f);
        uVar8 = uVar7;
        uVar3 = uVar3 >> bVar4 | uVar6 << 0x40 - bVar4;
        if ((uVar2 & 0x40) != 0) {
          uVar8 = 0;
          uVar3 = uVar7;
        }
        uVar6 = uVar8 << 4 | uVar3 >> 0x3c;
        uVar3 = uVar3 & 0xfffffffffffffff | (ulonglong)(uVar9 != 0 || uVar5 != 0);
        if (uVar3 < 0x800000000000001) {
          if (uVar3 == 0x800000000000000) {
            uVar6 = uVar6 + ((uint)uVar6 & 1);
          }
        }
        else {
          uVar6 = uVar6 + 1;
        }
      }
      else {
        uVar6 = 0;
      }
    }
    else {
      uVar6 = 0x7ff0000000000000;
    }
  }
  else {
    uVar6 = (uVar1 & 0x7fffffffffff) << 4 | uVar3 >> 0x3c | 0x7ff8000000000000;
  }
  return (double)(uVar1 & 0x8000000000000000 | uVar6);
}

