
int word_count(char *param_1)

{
  char cVar1;
  int iVar2;
  char *pcVar3;
  char *pcVar4;
  
  cVar1 = *param_1;
  iVar2 = 0;
  do {
    if (cVar1 == '\0') {
      return iVar2;
    }
    pcVar4 = param_1;
    if (cVar1 == ' ') goto LAB_00402663;
    do {
      iVar2 = iVar2 + 1;
      param_1 = pcVar4 + 1;
      if (pcVar4[1] == '\0') {
        return iVar2;
      }
      if (pcVar4[1] != ' ') {
        param_1 = pcVar4 + 2;
        if (pcVar4[2] == '\0') {
          return iVar2;
        }
        pcVar3 = param_1;
        if (pcVar4[2] != ' ') {
          while( true ) {
            param_1 = pcVar3 + 1;
            if (pcVar3[1] == '\0') {
              return iVar2;
            }
            if (pcVar3[1] == ' ') break;
            param_1 = pcVar3 + 2;
            if (pcVar3[2] == '\0') {
              return iVar2;
            }
            if (pcVar3[2] == ' ') break;
            pcVar3 = param_1;
          }
        }
      }
LAB_00402663:
      pcVar4 = param_1 + 1;
      if (param_1[1] == '\0') {
        return iVar2;
      }
    } while (param_1[1] != ' ');
    cVar1 = param_1[2];
    param_1 = param_1 + 2;
  } while( true );
}

