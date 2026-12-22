
void clearSelect(undefined8 param_1,long param_2,int param_3)

{
  long lVar1;
  long lVar2;
  long *plVar3;
  long lVar4;
  
  if (param_2 == 0) {
    return;
  }
  do {
    lVar1 = *(long *)(param_2 + 0x50);
    if (*(long *)(param_2 + 0x20) != 0) {
      exprListDeleteNN(param_1);
    }
    sqlite3SrcListDelete(param_1,*(undefined8 *)(param_2 + 0x28));
    if (*(long *)(param_2 + 0x30) != 0) {
      sqlite3ExprDeleteNN(param_1);
    }
    if (*(long *)(param_2 + 0x38) != 0) {
      exprListDeleteNN(param_1);
    }
    if (*(long *)(param_2 + 0x40) != 0) {
      sqlite3ExprDeleteNN(param_1);
    }
    if (*(long *)(param_2 + 0x48) != 0) {
      exprListDeleteNN(param_1);
    }
    if (*(long *)(param_2 + 0x60) != 0) {
      sqlite3ExprDeleteNN(param_1);
    }
    if (*(long *)(param_2 + 0x68) != 0) {
      sqlite3WithDelete_part_0(param_1);
    }
    lVar4 = *(long *)(param_2 + 0x78);
    if (lVar4 == 0) goto LAB_004120c8;
    do {
      lVar2 = *(long *)(lVar4 + 0x40);
      sqlite3WindowDelete(param_1,lVar4);
      lVar4 = lVar2;
    } while (lVar2 != 0);
    lVar4 = *(long *)(param_2 + 0x70);
    while (lVar4 != 0) {
      plVar3 = *(long **)(lVar4 + 0x38);
      if (plVar3 == (long *)0x0) {
        do {
                    /* WARNING: Do nothing block with infinite loop */
        } while( true );
      }
      lVar2 = *(long *)(lVar4 + 0x40);
      *plVar3 = lVar2;
      if (lVar2 != 0) {
        *(long **)(lVar2 + 0x38) = plVar3;
      }
      *(undefined8 *)(lVar4 + 0x38) = 0;
LAB_004120c8:
      lVar4 = *(long *)(param_2 + 0x70);
    }
    if (param_3 != 0) {
      sqlite3DbFreeNN(param_1,param_2);
    }
    param_3 = 1;
    param_2 = lVar1;
  } while (lVar1 != 0);
  return;
}

