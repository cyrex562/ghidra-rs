
void FUN_14000299c(char *param_1,longlong param_2,ulonglong param_3,ulonglong param_4)

{
  code *pcVar1;
  bool bVar2;
  ulonglong uVar3;
  
  if (param_4 != 0) {
    do {
      if (*param_1 == '\0') {
        if (param_3 == 0) {
          *param_1 = '\0';
          return;
        }
        uVar3 = 0;
        do {
          if (*(char *)(param_2 + uVar3) == '\0') {
            param_1[uVar3] = '\0';
            return;
          }
          bVar2 = param_4 - 1 != uVar3;
          param_1[uVar3] = *(char *)(param_2 + uVar3);
          uVar3 = uVar3 + 1;
        } while ((bVar2) && (uVar3 < param_3));
        if (param_4 != uVar3) {
          param_1[uVar3] = '\0';
          return;
        }
        break;
      }
      param_4 = param_4 - 1;
      param_1 = param_1 + 1;
    } while (param_4 != 0);
  }
                    /* WARNING: Does not return */
  pcVar1 = (code *)SoftwareBreakpoint(1,0x1400029c4);
  (*pcVar1)();
}

