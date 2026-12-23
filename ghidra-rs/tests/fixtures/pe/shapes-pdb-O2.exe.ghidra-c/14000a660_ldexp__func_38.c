
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

double __cdecl ldexp__func_38(double param_1,int param_2)

{
  longlong lVar1;
  uint uVar2;
  uint uVar3;
  double dVar4;
  uint uVar5;
  ulonglong uVar6;
  
  if ((!NAN(param_1)) && (((uint)((ulonglong)param_1 >> 0x34) & 0x7ff) < 0x7ff)) {
    dVar4 = (double)((ulonglong)param_1 & 0x8000000000000000);
    uVar6 = (longlong)param_1 * 2;
    lVar1 = 0x3f;
    if (uVar6 != 0) {
      for (; uVar6 >> lVar1 == 0; lVar1 = lVar1 + -1) {
      }
    }
    uVar3 = ((uint)lVar1 ^ 0xffffffc0) + 0xc;
    if ((ulonglong)ABS(param_1) >> 0x34 != 0) {
      uVar3 = (uint)(uVar6 >> 0x35);
    }
    if (-1 < param_2) {
      if ((int)(0x7fe - uVar3) < param_2) {
        return (double)((ulonglong)param_1 & 0x8000000000000000 | (ulonglong)DAT_14002a870);
      }
      uVar5 = uVar3 + param_2;
      if (uVar5 == 0 || SCARRY4(uVar3,param_2) != (int)uVar5 < 0) {
        return (double)((longlong)param_1 << ((byte)param_2 & 0x3f) | (ulonglong)dVar4);
      }
      if ((int)uVar3 < 1) {
        return (double)((longlong)param_1 << (1U - (char)uVar3 & 0x3f) & 0xfffffffffffffU |
                        (ulonglong)uVar5 << 0x34 | (ulonglong)dVar4);
      }
      return (double)(((ulonglong)(uint)param_2 << 0x34) + (longlong)param_1);
    }
    uVar5 = -param_2;
    if ((int)-uVar3 < param_2) {
      return (double)((longlong)param_1 - ((ulonglong)uVar5 << 0x34));
    }
    if (param_2 < (int)(-0x34 - uVar3)) {
      return dVar4;
    }
    uVar2 = 1 - (param_2 + uVar3);
    if ((int)uVar5 < (int)uVar2) {
      uVar2 = uVar5;
    }
    uVar5 = 0;
    for (dVar4 = param_1; ((ulonglong)dVar4 & 1) == 0;
        dVar4 = (double)((ulonglong)dVar4 >> 1 | 0x8000000000000000)) {
      uVar5 = uVar5 + 1;
    }
    uVar2 = uVar2 - 1 & 0x3f;
    uVar6 = 0;
    if (0 < (int)uVar3) {
      uVar6 = 0x10000000000000;
    }
    param_1 = (double)((ulonglong)param_1 & (ulonglong)DAT_14002a860 |
                      ~(ulonglong)(uVar5 == uVar2) &
                      ((uVar6 | (ulonglong)param_1 & 0xfffffffffffff) >> (sbyte)uVar2) + 1 >> 1 &
                      (ulonglong)DAT_14002a850);
  }
  return param_1;
}

