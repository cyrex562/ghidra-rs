
void FUN_140003398(char *param_1,longlong param_2,longlong param_3)

{
  char *pcVar1;
  code *pcVar2;
  longlong lVar3;
  
  if (param_3 != 0) {
    do {
      if (*param_1 == '\0') {
        lVar3 = 0;
        do {
          pcVar1 = (char *)(param_2 + lVar3);
          if (*pcVar1 == '\0') {
            *param_1 = '\0';
            return;
          }
          lVar3 = lVar3 + 1;
          *param_1 = *pcVar1;
          param_1 = param_1 + 1;
        } while (param_3 != lVar3);
        break;
      }
      param_3 = param_3 + -1;
      param_1 = param_1 + 1;
    } while (param_3 != 0);
  }
                    /* WARNING: Does not return */
  pcVar2 = (code *)SoftwareBreakpoint(1,0x1400033e0);
  (*pcVar2)();
}

