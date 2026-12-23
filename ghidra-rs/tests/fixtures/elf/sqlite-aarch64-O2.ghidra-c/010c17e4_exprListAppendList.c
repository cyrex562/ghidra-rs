
int * exprListAppendList(long *param_1,int *param_2,int *param_3,int param_4)

{
  int iVar1;
  int iVar2;
  undefined1 *puVar3;
  long lVar4;
  long lVar5;
  undefined1 *puVar6;
  long lVar7;
  undefined1 auStack_64 [4];
  
  if (param_3 != (int *)0x0) {
    if (param_2 == (int *)0x0) {
      iVar1 = 0;
    }
    else {
      iVar1 = *param_2;
    }
    if (0 < *param_3) {
      lVar7 = 0;
      do {
        lVar5 = *param_1;
        lVar4 = *(long *)(param_3 + lVar7 * 6 + 2);
        if (lVar4 == 0) {
          if (*(char *)(lVar5 + 99) != '\0') {
            return param_2;
          }
          puVar3 = (undefined1 *)0x0;
          if (param_4 != 0) {
LAB_010c1904:
            puVar6 = (undefined1 *)0x0;
            goto LAB_010c1908;
          }
        }
        else {
          puVar3 = (undefined1 *)exprDup(lVar5,lVar4,0,0);
          if (*(char *)(lVar5 + 99) != '\0') {
            if (puVar3 == (undefined1 *)0x0) {
              return param_2;
            }
            sqlite3ExprDeleteNN(lVar5,puVar3);
            return param_2;
          }
          if (param_4 != 0) {
            if (puVar3 == (undefined1 *)0x0) goto LAB_010c1904;
            puVar6 = puVar3;
            do {
              while( true ) {
                if ((*(uint *)(puVar6 + 4) & 0x41000) == 0) goto LAB_010c1908;
                if ((*(uint *)(puVar6 + 4) >> 0x12 & 1) == 0) break;
                puVar6 = *(undefined1 **)(*(long *)(puVar6 + 0x20) + 8);
                if (puVar6 == (undefined1 *)0x0) goto LAB_010c1908;
              }
              puVar6 = *(undefined1 **)(puVar6 + 0x10);
            } while (puVar6 != (undefined1 *)0x0);
LAB_010c1908:
            iVar2 = sqlite3ExprIsInteger(puVar6,auStack_64);
            if (iVar2 != 0) {
              *(undefined8 *)(puVar6 + 8) = 0;
              *puVar6 = 0x78;
              *(uint *)(puVar6 + 4) = *(uint *)(puVar6 + 4) & 0xcffffbff;
            }
          }
        }
        if (param_2 == (int *)0x0) {
          param_2 = (int *)sqlite3ExprListAppendNew(*param_1,puVar3);
LAB_010c196c:
          if (param_2 != (int *)0x0) goto LAB_010c1860;
        }
        else {
          iVar2 = *param_2;
          if (param_2[1] <= iVar2) {
            param_2 = (int *)sqlite3ExprListAppendGrow(*param_1,param_2,puVar3);
            goto LAB_010c196c;
          }
          *param_2 = iVar2 + 1;
          (param_2 + (long)iVar2 * 6 + 4)[0] = 0;
          (param_2 + (long)iVar2 * 6 + 4)[1] = 0;
          (param_2 + (long)iVar2 * 6 + 6)[0] = 0;
          (param_2 + (long)iVar2 * 6 + 6)[1] = 0;
          *(undefined1 **)(param_2 + (long)iVar2 * 6 + 2) = puVar3;
LAB_010c1860:
          *(char *)(param_2 + lVar7 * 6 + (long)iVar1 * 6 + 6) =
               (char)*(long *)((long)(param_3 + lVar7 * 6 + 2) + 0x10);
        }
        lVar7 = lVar7 + 1;
      } while (lVar7 < *param_3);
    }
  }
  return param_2;
}

