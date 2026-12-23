
void FUN_10002a10(char *param_1,int param_2,int param_3)

{
  code *pcVar1;
  int iVar2;
  bool bVar3;
  
  if (param_3 != 0) {
    do {
      param_3 = param_3 + -1;
      if (*param_1 == '\0') {
        iVar2 = 0;
        do {
          if (*(char *)(param_2 + iVar2) == '\0') {
            param_1[iVar2] = '\0';
            return;
          }
          param_1[iVar2] = *(char *)(param_2 + iVar2);
          bVar3 = param_3 != iVar2;
          iVar2 = iVar2 + 1;
        } while (bVar3);
        break;
      }
      param_1 = param_1 + 1;
    } while (param_3 != 0);
  }
                    /* WARNING: Does not return */
  pcVar1 = (code *)software_udf(0xfe,0x10002a46);
  (*pcVar1)();
}

