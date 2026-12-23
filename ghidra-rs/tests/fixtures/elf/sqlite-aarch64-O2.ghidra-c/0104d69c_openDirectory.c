
undefined8 openDirectory(undefined8 param_1,uint *param_2)

{
  uint uVar1;
  int iVar2;
  ulong uVar3;
  int *piVar4;
  char *pcVar5;
  ulong uVar6;
  c_char local_254 [516];
  
  sqlite3_snprintf(0x200,local_254,"%s",param_1);
  uVar3 = strlen(local_254);
  if (0 < (int)uVar3) {
    do {
      uVar6 = uVar3 & 0xffffffff;
      if (local_254[uVar6] == 0x2f) goto LAB_0104d71c;
      iVar2 = (int)uVar3;
      uVar3 = (ulong)(iVar2 - 1);
    } while (1 < iVar2);
  }
  if (local_254[0] != 0x2f) {
    local_254[0] = 0x2e;
  }
  uVar6 = 1;
LAB_0104d71c:
  local_254[uVar6] = 0;
  do {
    while (uVar1 = (*(code *)PTR_posixOpen_01118718)(local_254,0x80000,0x1a4), (int)uVar1 < 0) {
      piVar4 = __errno_location();
      if (*piVar4 != 4) goto LAB_0104d7b4;
    }
    if (2 < uVar1) {
      *param_2 = uVar1;
      return 0;
    }
    (*(code *)PTR_close_01118730)(uVar1);
    sqlite3_log(0x1c,"attempt to open \"%s\" as file descriptor %d",local_254,uVar1);
    iVar2 = (*(code *)PTR_posixOpen_01118718)("/dev/null",0,0);
  } while (-1 < iVar2);
  uVar1 = 0xffffffff;
LAB_0104d7b4:
  *param_2 = uVar1;
  sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0x943f,&DAT_01004379);
  piVar4 = __errno_location();
  iVar2 = *piVar4;
  pcVar5 = strerror(iVar2);
  sqlite3_log(0xe,"os_unix.c:%d: (%d) %s(%s) - %s",0x943f,iVar2,"openDirectory",local_254,pcVar5);
  return 0xe;
}

