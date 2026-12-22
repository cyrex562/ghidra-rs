
void closePendingFds(long param_1)

{
  long lVar1;
  undefined4 *puVar2;
  undefined4 *puVar3;
  int iVar4;
  int *piVar5;
  char *pcVar6;
  char *pcVar7;
  
  lVar1 = *(long *)(param_1 + 0x10);
  puVar3 = *(undefined4 **)(lVar1 + 0x28);
  while (puVar3 != (undefined4 *)0x0) {
    puVar2 = *(undefined4 **)(puVar3 + 2);
    iVar4 = (*(code *)PTR_close_004db220)(*puVar3);
    if (iVar4 != 0) {
      piVar5 = __errno_location();
      pcVar7 = *(char **)(param_1 + 0x38);
      iVar4 = *piVar5;
      pcVar6 = strerror(iVar4);
      if (pcVar7 == (char *)0x0) {
        pcVar7 = "";
      }
      sqlite3_log(0x100a,"os_unix.c:%d: (%d) %s(%s) - %s",0x8ada,iVar4,"close",pcVar7,pcVar6);
    }
    sqlite3_free(puVar3);
    puVar3 = puVar2;
  }
  *(undefined8 *)(lVar1 + 0x28) = 0;
  return;
}

