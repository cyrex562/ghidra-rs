
void whereApplyPartialIndexConstraints(char *param_1,undefined4 param_2,long param_3)

{
  char cVar1;
  int iVar2;
  int iVar3;
  ushort *puVar4;
  
  cVar1 = *param_1;
  while (cVar1 == ',') {
    whereApplyPartialIndexConstraints(*(undefined8 *)(param_1 + 0x10),param_2,param_3);
    param_1 = *(char **)(param_1 + 0x18);
    cVar1 = *param_1;
  }
  if (0 < *(int *)(param_3 + 0x14)) {
    iVar3 = 0;
    puVar4 = (ushort *)(*(long *)(param_3 + 0x20) + 0x12);
    do {
      if (((*puVar4 >> 2 & 1) == 0) &&
         (iVar2 = sqlite3ExprCompare(0,*(undefined8 *)(puVar4 + -9),param_1,param_2), iVar2 == 0)) {
        *puVar4 = *puVar4 | 4;
      }
      iVar3 = iVar3 + 1;
      puVar4 = puVar4 + 0x1c;
    } while (iVar3 < *(int *)(param_3 + 0x14));
  }
  return;
}

