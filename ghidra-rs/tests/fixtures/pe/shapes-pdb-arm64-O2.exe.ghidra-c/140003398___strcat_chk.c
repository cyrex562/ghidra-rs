
uchar * __strcat_chk(uchar *param_1,uchar *param_2,ulong64 param_3)

{
  uchar *puVar1;
  code *pcVar2;
  uchar *puVar3;
  ulong64 uVar4;
  
  if (param_3 != 0) {
    puVar3 = param_1;
    do {
      if (*puVar3 == '\0') {
        uVar4 = 0;
        do {
          puVar1 = param_2 + uVar4;
          if (*puVar1 == '\0') {
            *puVar3 = '\0';
            return param_1;
          }
          uVar4 = uVar4 + 1;
          *puVar3 = *puVar1;
          puVar3 = puVar3 + 1;
        } while (param_3 != uVar4);
        break;
      }
      param_3 = param_3 - 1;
      puVar3 = puVar3 + 1;
    } while (param_3 != 0);
  }
                    /* WARNING: Does not return */
  pcVar2 = (code *)SoftwareBreakpoint(1,0x1400033e0);
  (*pcVar2)();
}

