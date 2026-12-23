
int unixRandomness(undefined8 param_1,int param_2,____u8 param_3)

{
  __pid_t _Var1;
  uint uVar2;
  int iVar3;
  int *piVar4;
  char *pcVar5;
  time_t local_68;
  
  fastMemset(param_3,0,(long)param_2);
  randomnessPid = getpid();
  do {
    while (uVar2 = (*(code *)PTR_posixOpen_01118718)("/dev/urandom",0x80000,0x1a4), -1 < (int)uVar2)
    {
      if (2 < uVar2) goto LAB_01036930;
      (*(code *)PTR_close_01118730)(uVar2);
      sqlite3_log(0x1c,"attempt to open \"%s\" as file descriptor %d","/dev/urandom",uVar2);
      iVar3 = (*(code *)PTR_posixOpen_01118718)("/dev/null",0,0);
      if (iVar3 < 0) goto LAB_0103690c;
    }
    piVar4 = __errno_location();
  } while (*piVar4 == 4);
LAB_0103690c:
  time(&local_68);
  _Var1 = randomnessPid;
  *(time_t *)param_3 = local_68;
  *(__pid_t *)(param_3 + 8) = _Var1;
  return 0xc;
  while (piVar4 = __errno_location(), *piVar4 == 4) {
LAB_01036930:
    iVar3 = (*(code *)PTR_read_011187d8)(uVar2,param_3,(long)param_2);
    if (-1 < iVar3) break;
  }
  iVar3 = (*(code *)PTR_close_01118730)(uVar2);
  if (iVar3 != 0) {
    piVar4 = __errno_location();
    iVar3 = *piVar4;
    pcVar5 = strerror(iVar3);
    sqlite3_log(0x100a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9fdc,iVar3,"close","",pcVar5);
  }
  return param_2;
}

