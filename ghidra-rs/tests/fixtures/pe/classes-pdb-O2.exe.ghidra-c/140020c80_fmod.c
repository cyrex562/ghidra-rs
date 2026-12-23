
double __cdecl fmod(double param_1,double param_2)

{
  longlong lVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  uint uVar7;
  
  uVar5 = (longlong)param_2 * 2;
  if (uVar5 == 0) {
LAB_140020cbe:
    return (param_1 * param_2) / (param_1 * param_2);
  }
  uVar2 = (uint)((ulonglong)param_1 >> 0x34) & 0x7ff;
  uVar3 = (ulonglong)uVar2;
  if (uVar2 == 0x7ff || NAN(param_2)) goto LAB_140020cbe;
  if ((ulonglong)((longlong)param_1 * 2) <= uVar5) {
    if ((longlong)param_1 * 2 != uVar5) {
      return param_1;
    }
    goto LAB_140020de5;
  }
  uVar7 = (uint)((ulonglong)param_2 >> 0x34) & 0x7ff;
  if (uVar2 == 0) {
    uVar3 = 0;
    for (lVar1 = (longlong)param_1 << 0xc; -1 < lVar1; lVar1 = lVar1 * 2) {
      uVar3 = (ulonglong)((int)uVar3 - 1);
    }
    uVar5 = (longlong)param_1 << (1U - (char)uVar3 & 0x3f);
    if (uVar7 != 0) goto LAB_140020cfc;
LAB_140020d37:
    uVar7 = 0;
    for (lVar1 = (longlong)param_2 << 0xc; -1 < lVar1; lVar1 = lVar1 * 2) {
      uVar7 = uVar7 - 1;
    }
    uVar4 = (longlong)param_2 << (1U - (char)uVar7 & 0x3f);
    if ((int)uVar3 <= (int)uVar7) goto LAB_140020d66;
LAB_140020d7b:
    do {
      uVar6 = uVar5 - uVar4;
      if ((-1 < (longlong)uVar6) && (uVar5 = uVar6, uVar6 == 0)) goto LAB_140020de5;
      uVar5 = uVar5 * 2;
      uVar2 = (int)uVar3 - 1;
      uVar3 = (ulonglong)uVar2;
    } while ((int)uVar7 < (int)uVar2);
    uVar3 = (ulonglong)uVar7;
    uVar4 = uVar5 - uVar4;
  }
  else {
    uVar5 = (ulonglong)param_1 & 0xfffffffffffff | 0x10000000000000;
    if (uVar7 == 0) goto LAB_140020d37;
LAB_140020cfc:
    uVar4 = (ulonglong)param_2 & 0xfffffffffffff | 0x10000000000000;
    if ((int)uVar7 < (int)uVar3) goto LAB_140020d7b;
LAB_140020d66:
    uVar4 = uVar5 - uVar4;
  }
  if (((longlong)uVar4 < 0) || (uVar5 = uVar4, uVar4 != 0)) {
    uVar4 = uVar5;
    if (uVar5 < 0x10000000000000) {
      do {
        uVar5 = uVar4 * 2;
        uVar2 = (int)uVar3 - 1;
        uVar3 = (ulonglong)uVar2;
        uVar6 = uVar4 >> 0x33;
        uVar4 = uVar5;
      } while (uVar6 == 0);
    }
    else {
      uVar2 = (uint)uVar3;
    }
    if ((int)uVar2 < 1) {
      return (double)(uVar5 >> (1U - (char)uVar3 & 0x3f) | (ulonglong)param_1 & 0x8000000000000000);
    }
    return (double)(uVar3 << 0x34 | uVar5 + 0xfff0000000000000 |
                   (ulonglong)param_1 & 0x8000000000000000);
  }
LAB_140020de5:
  return param_1 * 0.0;
}

