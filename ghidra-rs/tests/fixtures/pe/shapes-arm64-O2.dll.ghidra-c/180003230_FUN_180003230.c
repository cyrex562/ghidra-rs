
void FUN_180003230(longlong param_1,longlong param_2,longlong param_3)

{
  code *pcVar1;
  longlong lVar2;
  
  lVar2 = 0;
  if (param_3 == 0) {
LAB_18000325c:
    if (lVar2 != param_3) {
      *(undefined1 *)(param_1 + lVar2) = 0;
      return;
    }
  }
  else {
    do {
      if (*(char *)(param_2 + lVar2) == '\0') goto LAB_18000325c;
      *(char *)(param_1 + lVar2) = *(char *)(param_2 + lVar2);
      lVar2 = lVar2 + 1;
    } while (param_3 != lVar2);
  }
                    /* WARNING: Does not return */
  pcVar1 = (code *)SoftwareBreakpoint(1,0x18000325c);
  (*pcVar1)();
}

