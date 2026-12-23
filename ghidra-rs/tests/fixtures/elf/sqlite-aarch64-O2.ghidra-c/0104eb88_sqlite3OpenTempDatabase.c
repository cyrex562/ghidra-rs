
undefined8 sqlite3OpenTempDatabase(undefined8 *param_1)

{
  undefined4 uVar1;
  int iVar2;
  undefined8 *puVar3;
  undefined8 local_18;
  
  puVar3 = (undefined8 *)*param_1;
  if ((*(long *)(puVar3[4] + 0x28) != 0) || (*(char *)((long)param_1 + 0x10b) != '\0')) {
    return 0;
  }
  iVar2 = sqlite3BtreeOpen(*puVar3,0,puVar3,&local_18,0,0x21e);
  if (iVar2 == 0) {
    uVar1 = *(undefined4 *)(puVar3 + 0xe);
    *(undefined8 *)(puVar3[4] + 0x28) = local_18;
    iVar2 = sqlite3BtreeSetPageSize(local_18,uVar1,0,0);
    if (iVar2 != 7) {
      return 0;
    }
    if (*(char *)((long)puVar3 + 99) != '\0') {
      return 1;
    }
    if (*(char *)((long)puVar3 + 100) != '\0') {
      return 1;
    }
    *(undefined1 *)((long)puVar3 + 99) = 1;
    if (0 < *(int *)((long)puVar3 + 0xdc)) {
      *(undefined4 *)(puVar3 + 0x32) = 1;
    }
    param_1 = (undefined8 *)puVar3[0x2b];
    *(undefined2 *)((long)puVar3 + 0x19c) = 0;
    *(int *)(puVar3 + 0x33) = *(int *)(puVar3 + 0x33) + 1;
    if (param_1 == (undefined8 *)0x0) {
      return 1;
    }
    iVar2 = 7;
  }
  else {
    sqlite3ErrorMsg(param_1,"unable to open a temporary database file for storing temporary tables")
    ;
  }
  *(int *)(param_1 + 3) = iVar2;
  return 1;
}

