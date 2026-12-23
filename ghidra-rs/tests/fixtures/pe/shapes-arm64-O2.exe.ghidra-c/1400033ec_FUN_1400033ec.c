
void FUN_1400033ec(longlong param_1,longlong param_2,ulonglong param_3,ulonglong param_4)

{
  code *pcVar1;
  ulonglong uVar2;
  undefined1 *puVar3;
  longlong lVar4;
  
  if (param_4 < param_3) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x140003444);
    (*pcVar1)();
  }
  uVar2 = 0;
  if (param_3 == 0) {
LAB_140003420:
    lVar4 = param_3 - uVar2;
    if (uVar2 <= param_3 && lVar4 != 0) {
      puVar3 = (undefined1 *)(param_1 + uVar2);
      do {
        lVar4 = lVar4 + -1;
        *puVar3 = 0;
        puVar3 = puVar3 + 1;
      } while (lVar4 != 0);
    }
  }
  else {
    do {
      if (*(char *)(param_2 + uVar2) == '\0') goto LAB_140003420;
      *(char *)(param_1 + uVar2) = *(char *)(param_2 + uVar2);
      uVar2 = uVar2 + 1;
    } while (param_3 != uVar2);
  }
  return;
}

