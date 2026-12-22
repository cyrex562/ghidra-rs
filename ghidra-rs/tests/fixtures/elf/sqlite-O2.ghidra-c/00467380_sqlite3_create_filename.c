
undefined4 *
sqlite3_create_filename(char *param_1,char *param_2,char *param_3,int param_4,undefined8 *param_5)

{
  char *pcVar1;
  int iVar2;
  size_t sVar3;
  size_t sVar4;
  size_t sVar5;
  undefined4 *puVar6;
  long lVar7;
  undefined1 *__dest;
  undefined1 *puVar8;
  undefined8 *puVar9;
  
  param_4 = param_4 * 2;
  sVar3 = strlen(param_1);
  sVar4 = strlen(param_2);
  sVar5 = strlen(param_3);
  lVar7 = sVar3 + 10 + sVar4 + sVar5;
  if (0 < param_4) {
    puVar9 = param_5;
    do {
      pcVar1 = (char *)*puVar9;
      puVar9 = puVar9 + 1;
      sVar3 = strlen(pcVar1);
      lVar7 = lVar7 + 1 + sVar3;
    } while (param_5 + (ulong)(param_4 - 1) + 1 != puVar9);
  }
  iVar2 = sqlite3_initialize();
  if ((iVar2 != 0) || (puVar6 = (undefined4 *)sqlite3Malloc(lVar7), puVar6 == (undefined4 *)0x0)) {
    return (undefined4 *)0x0;
  }
  *puVar6 = 0;
  sVar3 = strlen(param_1);
  puVar8 = (undefined1 *)((long)puVar6 + sVar3 + 5);
  memcpy(puVar6 + 1,param_1,sVar3 + 1);
  if (0 < param_4) {
    puVar9 = param_5 + (ulong)(param_4 - 1) + 1;
    __dest = puVar8;
    do {
      pcVar1 = (char *)*param_5;
      param_5 = param_5 + 1;
      sVar3 = strlen(pcVar1);
      puVar8 = __dest + sVar3 + 1;
      memcpy(__dest,pcVar1,sVar3 + 1);
      __dest = puVar8;
    } while (puVar9 != param_5);
  }
  *puVar8 = 0;
  sVar3 = strlen(param_2);
  memcpy(puVar8 + 1,param_2,sVar3 + 1);
  sVar4 = strlen(param_3);
  memcpy(puVar8 + sVar3 + 2,param_3,sVar4 + 1);
  *(undefined2 *)(puVar8 + sVar3 + 2 + sVar4 + 1) = 0;
  return puVar6 + 1;
}

