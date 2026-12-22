
void sqlite3ParserReset(long *param_1)

{
  int *piVar1;
  long *plVar2;
  long lVar3;
  long lVar4;
  undefined2 uVar5;
  
  plVar2 = (long *)param_1[0x30];
  lVar3 = *param_1;
  do {
    while( true ) {
      if (plVar2 == (long *)0x0) {
        if (param_1[10] != 0) {
          sqlite3DbFreeNN(lVar3);
        }
        if (param_1[0xb] != 0) {
          exprListDeleteNN(lVar3);
        }
        if (lVar3 != 0) {
          piVar1 = (int *)(lVar3 + 0x198);
          *piVar1 = *piVar1 - (uint)*(byte *)((long)param_1 + 0x24);
          uVar5 = 0;
          if (*piVar1 == 0) {
            uVar5 = *(undefined2 *)(lVar3 + 0x19e);
          }
          *(undefined2 *)(lVar3 + 0x19c) = uVar5;
        }
        *(undefined1 *)((long)param_1 + 0x24) = 0;
        return;
      }
      lVar4 = plVar2[1];
      param_1[0x30] = *plVar2;
      (*(code *)plVar2[2])(lVar3,lVar4);
      if (lVar3 != 0) break;
LAB_00412443:
      sqlite3_free(plVar2);
LAB_0041244b:
      plVar2 = (long *)param_1[0x30];
    }
    if (*(long *)(lVar3 + 0x2f8) == 0) {
      if (*(long **)(lVar3 + 0x1e8) <= plVar2) goto LAB_00412443;
      if (plVar2 < *(long **)(lVar3 + 0x1d8)) {
        if (plVar2 < *(long **)(lVar3 + 0x1e0)) goto LAB_00412443;
        *plVar2 = *(long *)(lVar3 + 0x1c0);
        *(long **)(lVar3 + 0x1c0) = plVar2;
      }
      else {
        *plVar2 = *(long *)(lVar3 + 0x1d0);
        *(long **)(lVar3 + 0x1d0) = plVar2;
      }
      goto LAB_0041244b;
    }
    measureAllocationSize(lVar3,plVar2);
    plVar2 = (long *)param_1[0x30];
  } while( true );
}

