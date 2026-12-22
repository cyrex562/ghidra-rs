
/* WARNING: Removing unreachable block (ram,0x0043f130) */

longlong __strcat_chk(longlong param_1,longlong param_2,longlong param_3,longlong param_4)

{
  char *pcVar1;
  code *pcVar2;
  longlong unaff_g2;
  longlong lVar3;
  longlong lVar4;
  
  if (param_3 != 0) {
    param_4 = 0;
    do {
      if (*(char *)(param_1 + param_4) == '\0') {
        lVar4 = 0;
        goto LAB_0043f174;
      }
      param_4 = param_4 + 1;
    } while (param_4 != param_3);
  }
  goto LAB_0043f198;
  while( true ) {
    lVar3 = (param_4 - param_3) + lVar4;
    lVar4 = lVar4 + 1;
    *(char *)(unaff_g2 + param_4) = *pcVar1;
    if (lVar3 == -1) break;
LAB_0043f174:
    pcVar1 = (char *)(param_2 + lVar4);
    unaff_g2 = param_1 + lVar4;
    if (*pcVar1 == '\0') goto LAB_0043f19c;
  }
LAB_0043f198:
  pcVar2 = (code *)sw_trap(5);
  (*pcVar2)();
LAB_0043f19c:
  *(undefined1 *)(unaff_g2 + param_4) = 0;
  return param_1;
}

