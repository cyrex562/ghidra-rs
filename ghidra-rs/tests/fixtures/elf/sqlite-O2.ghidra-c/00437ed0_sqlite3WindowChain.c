
void sqlite3WindowChain(undefined8 *param_1,long param_2,long *param_3)

{
  byte bVar1;
  long lVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  long lVar5;
  char *pcVar6;
  
  lVar2 = *(long *)(param_2 + 8);
  if (lVar2 == 0) {
    return;
  }
joined_r0x00437ee6:
  if (param_3 == (long *)0x0) {
    sqlite3ErrorMsg(param_1,"no such window: %s",lVar2);
    return;
  }
  lVar5 = 0;
  do {
    bVar1 = *(byte *)(*param_3 + lVar5);
    if (bVar1 == *(byte *)(lVar2 + lVar5)) {
      if (bVar1 == 0) {
        pcVar6 = "PARTITION clause";
        if ((*(long *)(param_2 + 0x10) != 0) ||
           (((param_3[3] != 0 && (pcVar6 = "ORDER BY clause", *(long *)(param_2 + 0x18) != 0)) ||
            (pcVar6 = "frame specification", *(char *)((long)param_3 + 0x23) == '\0')))) {
          sqlite3ErrorMsg(param_1,"cannot override %s of window: %s",pcVar6,lVar2);
          return;
        }
        uVar3 = *param_1;
        uVar4 = sqlite3ExprListDup(uVar3,param_3[2],0);
        *(undefined8 *)(param_2 + 0x10) = uVar4;
        if (param_3[3] != 0) {
          uVar4 = sqlite3ExprListDup(uVar3,param_3[3],0);
          *(undefined8 *)(param_2 + 0x18) = uVar4;
        }
        if (*(long *)(param_2 + 8) != 0) {
          sqlite3DbFreeNN(uVar3);
        }
        *(undefined8 *)(param_2 + 8) = 0;
        return;
      }
    }
    else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(lVar2 + lVar5)]) break;
    lVar5 = lVar5 + 1;
  } while( true );
  param_3 = (long *)param_3[8];
  goto joined_r0x00437ee6;
}

