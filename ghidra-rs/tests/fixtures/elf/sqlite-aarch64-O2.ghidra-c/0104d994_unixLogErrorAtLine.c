
undefined4
unixLogErrorAtLine(undefined4 param_1,undefined8 param_2,char *param_3,undefined4 param_4)

{
  char *pcVar1;
  int __errnum;
  int *piVar2;
  char *pcVar3;
  
  piVar2 = __errno_location();
  __errnum = *piVar2;
  pcVar3 = strerror(__errnum);
  pcVar1 = "";
  if (param_3 != (char *)0x0) {
    pcVar1 = param_3;
  }
  sqlite3_log(param_1,"os_unix.c:%d: (%d) %s(%s) - %s",param_4,__errnum,param_2,pcVar1,pcVar3);
  return param_1;
}

