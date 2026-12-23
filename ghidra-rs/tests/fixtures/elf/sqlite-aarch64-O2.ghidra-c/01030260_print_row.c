
undefined8 print_row(undefined8 param_1,uint param_2,undefined8 *param_3,undefined8 *param_4)

{
  char *pcVar1;
  long lVar2;
  
  if (0 < (int)param_2) {
    pcVar1 = "NULL";
    if ((char *)*param_3 != (char *)0x0) {
      pcVar1 = (char *)*param_3;
    }
    printf("%s%s=%s","",(char *)*param_4,pcVar1);
    if (param_2 != 1) {
      lVar2 = (ulong)param_2 - 1;
      do {
        param_4 = param_4 + 1;
        param_3 = param_3 + 1;
        pcVar1 = "NULL";
        if ((char *)*param_3 != (char *)0x0) {
          pcVar1 = (char *)*param_3;
        }
        printf("%s%s=%s"," ",(char *)*param_4,pcVar1);
        lVar2 = lVar2 + -1;
      } while (lVar2 != 0);
    }
  }
  putchar(10);
  return 0;
}

