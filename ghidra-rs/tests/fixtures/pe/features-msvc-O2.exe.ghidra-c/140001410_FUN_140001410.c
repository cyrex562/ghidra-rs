
ulonglong FUN_140001410(undefined4 param_1,uint param_2,uint param_3)

{
  switch(param_1) {
  case 0:
    return (ulonglong)(param_2 + param_3);
  case 1:
    return (ulonglong)(param_2 - param_3);
  case 2:
    return (ulonglong)(param_2 * param_3);
  case 3:
    if (param_3 != 0) {
      return (longlong)(int)param_2 / (longlong)(int)param_3 & 0xffffffff;
    }
    break;
  case 4:
    return (ulonglong)(param_2 & param_3);
  case 5:
    return (ulonglong)(param_2 | param_3);
  case 6:
    return (ulonglong)(param_2 ^ param_3);
  case 7:
    return (ulonglong)(param_2 << ((byte)param_3 & 0xf));
  case 8:
    return (ulonglong)(uint)((int)param_2 >> ((byte)param_3 & 0xf));
  case 9:
    return (ulonglong)-param_2;
  case 10:
    return (ulonglong)~param_2;
  }
  return 0;
}

