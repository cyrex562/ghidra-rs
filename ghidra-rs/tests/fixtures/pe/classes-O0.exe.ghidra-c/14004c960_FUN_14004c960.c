
char * FUN_14004c960(char *param_1,char *param_2)

{
  char cVar1;
  int iVar2;
  char *pcVar3;
  
  if (param_1 != param_2) {
    iVar2 = (int)*param_1;
    pcVar3 = param_1;
    if (iVar2 == 0x5f) {
      if (param_1 + 1 != param_2) {
        cVar1 = param_1[1];
        if ((int)cVar1 - 0x30U < 10) {
          param_1 = param_1 + 2;
        }
        else {
          pcVar3 = param_1 + 2;
          if (pcVar3 != param_2 && cVar1 == '_') {
            do {
              cVar1 = *pcVar3;
              pcVar3 = pcVar3 + 1;
              if (9 < (int)cVar1 - 0x30U) {
                if (cVar1 == '_') {
                  param_1 = pcVar3;
                }
                return param_1;
              }
            } while (pcVar3 != param_2);
          }
        }
      }
    }
    else {
      while (iVar2 - 0x30U < 10) {
        pcVar3 = pcVar3 + 1;
        if (pcVar3 == param_2) {
          return param_2;
        }
        iVar2 = (int)*pcVar3;
      }
    }
  }
  return param_1;
}

