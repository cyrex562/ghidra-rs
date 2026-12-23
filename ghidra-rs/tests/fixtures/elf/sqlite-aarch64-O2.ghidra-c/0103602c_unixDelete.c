
undefined8 unixDelete(undefined8 param_1,char *param_2,ulong param_3)

{
  int iVar1;
  undefined8 uVar2;
  int *piVar3;
  char *pcVar4;
  char *pcVar5;
  int local_24;
  
  iVar1 = (*(code *)PTR_unlink_01118898)(param_2);
  if (iVar1 == -1) {
    piVar3 = __errno_location();
    iVar1 = *piVar3;
    if (iVar1 == 2) {
      uVar2 = 0x170a;
    }
    else {
      pcVar4 = strerror(iVar1);
      pcVar5 = "";
      if (param_2 != (char *)0x0) {
        pcVar5 = param_2;
      }
      sqlite3_log(0xa0a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9e92,iVar1,"unlink",pcVar5,pcVar4);
      uVar2 = 0xa0a;
    }
  }
  else if (((param_3 & 1) == 0) ||
          (iVar1 = (*(code *)PTR_openDirectory_011188b0)(param_2,&local_24), iVar1 != 0)) {
    uVar2 = 0;
  }
  else {
    iVar1 = fsync(local_24);
    if (iVar1 == 0) {
      uVar2 = 0;
    }
    else {
      piVar3 = __errno_location();
      iVar1 = *piVar3;
      pcVar4 = strerror(iVar1);
      pcVar5 = "";
      if (param_2 != (char *)0x0) {
        pcVar5 = param_2;
      }
      uVar2 = 0x50a;
      sqlite3_log(0x50a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9e9c,iVar1,"fsync",pcVar5,pcVar4);
    }
    iVar1 = (*(code *)PTR_close_01118730)(local_24);
    if (iVar1 != 0) {
      piVar3 = __errno_location();
      iVar1 = *piVar3;
      pcVar5 = strerror(iVar1);
      sqlite3_log(0x100a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9e9e,iVar1,"close","",pcVar5);
    }
  }
  return uVar2;
}

