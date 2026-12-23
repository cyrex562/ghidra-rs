
uchar * __strncat_chk(uchar *param_1,uchar *param_2,ulong64 param_3,ulong64 param_4)

{
  code *pcVar1;
  bool bVar2;
  uchar *puVar3;
  ulonglong uVar4;
  
  if (param_4 != 0) {
    puVar3 = param_1;
    do {
      if (*puVar3 == '\0') {
        if (param_3 == 0) {
          *puVar3 = '\0';
          return param_1;
        }
        uVar4 = 0;
        do {
          if (param_2[uVar4] == '\0') {
            puVar3[uVar4] = '\0';
            return param_1;
          }
          bVar2 = param_4 - 1 != uVar4;
          puVar3[uVar4] = param_2[uVar4];
          uVar4 = uVar4 + 1;
        } while ((bVar2) && (uVar4 < param_3));
        if (param_4 != uVar4) {
          puVar3[uVar4] = '\0';
          return param_1;
        }
        break;
      }
      param_4 = param_4 - 1;
      puVar3 = puVar3 + 1;
    } while (param_4 != 0);
  }
                    /* WARNING: Does not return */
  pcVar1 = (code *)SoftwareBreakpoint(1,0x14000333c);
  (*pcVar1)();
}

