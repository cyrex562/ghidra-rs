
/* WARNING: Removing unreachable block (ram,0x0023c1c8) */

longlong __strncat_chk(longlong param_1,longlong param_2,ulonglong param_3,longlong param_4,
                      longlong param_5)

{
  code *pcVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar4;
  
  if (param_4 != 0) {
    param_5 = 0;
    do {
      lVar4 = param_4;
      if (*(char *)(param_1 + param_5) == '\0') goto LAB_0023c200;
      param_5 = param_5 + 1;
    } while (param_5 != param_4);
  }
  do {
    pcVar1 = (code *)sw_trap(5);
    (*pcVar1)();
    lVar4 = param_4;
LAB_0023c200:
    if (param_3 == 0) {
      *(undefined1 *)(param_1 + param_5) = 0;
      return param_1;
    }
    uVar2 = 0;
    param_4 = param_5 - lVar4;
    do {
      if (*(char *)(param_2 + uVar2) == '\0') {
        *(undefined1 *)(param_1 + uVar2 + param_5) = 0;
        return param_1;
      }
      *(char *)(param_1 + uVar2 + param_5) = *(char *)(param_2 + uVar2);
      lVar3 = param_4 + uVar2;
      uVar2 = uVar2 + 1;
    } while ((lVar3 != -1) && (uVar2 < param_3));
    param_2 = 0;
  } while ((param_5 - lVar4) + uVar2 == 0);
  *(undefined1 *)(param_1 + uVar2 + param_5) = 0;
  return param_1;
}

