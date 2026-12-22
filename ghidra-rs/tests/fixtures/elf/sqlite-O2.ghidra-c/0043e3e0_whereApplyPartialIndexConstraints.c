
void whereApplyPartialIndexConstraints(char *param_1,undefined4 param_2,long param_3)

{
  char cVar1;
  int iVar2;
  long *plVar3;
  int iVar4;
  
  cVar1 = *param_1;
  while (cVar1 == ',') {
    whereApplyPartialIndexConstraints(*(undefined8 *)(param_1 + 0x10),param_2,param_3);
    param_1 = *(char **)(param_1 + 0x18);
    cVar1 = *param_1;
  }
  if (0 < *(int *)(param_3 + 0x14)) {
    plVar3 = *(long **)(param_3 + 0x20);
    iVar4 = 0;
    do {
      if ((((*(byte *)((long)plVar3 + 0x12) & 4) == 0) && (*plVar3 != 0)) &&
         (iVar2 = sqlite3ExprCompare_part_0(0,*plVar3,param_1,param_2), iVar2 == 0)) {
        *(ushort *)((long)plVar3 + 0x12) = *(ushort *)((long)plVar3 + 0x12) | 4;
      }
      iVar4 = iVar4 + 1;
      plVar3 = plVar3 + 7;
    } while (iVar4 < *(int *)(param_3 + 0x14));
  }
  return;
}

