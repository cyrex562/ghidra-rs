
double ldexp__func_35(double param_1,int param_2)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  ulonglong uVar4;
  
  if ((NAN(param_1)) || (0x7fe < ((ulonglong)param_1 >> 0x34 & 0x7ff))) {
    return param_1;
  }
  uVar4 = (ulonglong)param_1 >> 0x34 & 0x7ff;
  iVar3 = 0xb - (int)LZCOUNT((longlong)param_1 << 1);
  if (uVar4 != 0) {
    iVar3 = (int)uVar4;
  }
  if (param_2 < 0) {
    uVar1 = -param_2;
    if (param_2 + iVar3 != 0 && param_2 + iVar3 < 0 == SCARRY4(param_2,iVar3)) {
      return (double)((longlong)param_1 - ((ulonglong)uVar1 << 0x34));
    }
    if (param_2 < -0x34 - iVar3) {
      return (double)((ulonglong)param_1 & 0x8000000000000000);
    }
    uVar2 = (1 - param_2) - iVar3;
    if ((int)uVar2 <= (int)uVar1) {
      uVar1 = uVar2;
    }
    uVar4 = 0x10000000000000;
    if (iVar3 < 1) {
      uVar4 = 0;
    }
    uVar4 = ((uVar4 | (ulonglong)param_1 & 0xfffffffffffff) >> ((ulonglong)(uVar1 - 1) & 0x3f)) + 1
            >> 1;
  }
  else {
    if (param_2 <= 0x7fe - iVar3) {
      if (iVar3 + param_2 < 1) {
        uVar4 = (longlong)param_1 << ((ulonglong)(uint)param_2 & 0x3f);
      }
      else {
        if (0 < iVar3) {
          return (double)((longlong)param_1 + ((ulonglong)(uint)param_2 << 0x34));
        }
        uVar4 = (longlong)param_1 << ((ulonglong)(1 - iVar3) & 0x3f) & 0xfffffffffffffU |
                (ulonglong)(uint)(iVar3 + param_2) << 0x34;
      }
      return (double)(uVar4 | (ulonglong)param_1 & 0x8000000000000000);
    }
    uVar4 = 0x7ff0000000000000;
  }
  return (double)((ulonglong)param_1 ^ ((ulonglong)param_1 ^ uVar4) & 0x7ff8000000000000);
}

