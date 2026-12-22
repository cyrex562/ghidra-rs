
undefined8 print_row(undefined8 param_1,int param_2,long param_3,long param_4)

{
  long lVar1;
  char *pcVar2;
  long lVar3;
  char *pcVar4;
  
  if (0 < param_2) {
    lVar3 = 0;
    do {
      pcVar4 = *(char **)(param_3 + lVar3 * 8);
      lVar1 = lVar3 * 8;
      pcVar2 = "";
      if (pcVar4 == (char *)0x0) {
        pcVar4 = "NULL";
      }
      if (lVar3 != 0) {
        pcVar2 = " ";
      }
      lVar3 = lVar3 + 1;
      __printf_chk(2,"%s%s=%s",pcVar2,*(undefined8 *)(param_4 + lVar1),pcVar4);
    } while (param_2 != lVar3);
  }
  putchar(10);
  return 0;
}

