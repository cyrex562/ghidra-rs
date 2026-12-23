
void closePendingFds(long param_1)

{
  char *pcVar1;
  undefined4 *puVar2;
  int iVar3;
  int *piVar4;
  char *pcVar5;
  long lVar6;
  undefined4 *puVar7;
  char *pcVar8;
  
  lVar6 = *(long *)(param_1 + 0x10);
  puVar2 = *(undefined4 **)(lVar6 + 0x28);
  while (puVar2 != (undefined4 *)0x0) {
    puVar7 = *(undefined4 **)(puVar2 + 2);
    iVar3 = (*(code *)PTR_close_01118730)(*puVar2);
    if (iVar3 != 0) {
      pcVar8 = *(char **)(param_1 + 0x38);
      piVar4 = __errno_location();
      iVar3 = *piVar4;
      pcVar5 = strerror(iVar3);
      pcVar1 = "";
      if (pcVar8 != (char *)0x0) {
        pcVar1 = pcVar8;
      }
      sqlite3_log(0x100a,"os_unix.c:%d: (%d) %s(%s) - %s",0x8ada,iVar3,"close",pcVar1,pcVar5);
    }
    if (sqlite3Config != 0) {
      iVar3 = (*DAT_01118580)(puVar2);
      sqlite3Stat = sqlite3Stat - iVar3;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar2);
    puVar2 = puVar7;
  }
  *(undefined8 *)(lVar6 + 0x28) = 0;
  return;
}

