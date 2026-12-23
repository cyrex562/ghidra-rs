
undefined1 * sqlite3ExprListToValues(undefined8 *param_1,int param_2,int *param_3)

{
  undefined1 *puVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  undefined1 *puVar5;
  char *pcVar6;
  
  if (0 < *param_3) {
    lVar3 = 0;
    puVar5 = (undefined1 *)0x0;
    lVar4 = 8;
    do {
      pcVar6 = *(char **)((long)param_3 + lVar4);
      if (*pcVar6 == -0x50) {
        iVar2 = **(int **)(pcVar6 + 0x20);
        if (iVar2 != param_2) goto LAB_0109503c;
      }
      else {
        iVar2 = 1;
        if (param_2 != 1) {
LAB_0109503c:
          pcVar6 = "s";
          if (iVar2 < 2) {
            pcVar6 = "";
          }
          sqlite3ErrorMsg(param_1,"IN(...) element has %d term%s - expected %d",iVar2,pcVar6,param_2
                         );
          break;
        }
      }
      puVar1 = (undefined1 *)
               sqlite3SelectNew(param_1,*(undefined8 *)(pcVar6 + 0x20),0,0,0,0,0,0x200,0);
      pcVar6[0x20] = '\0';
      pcVar6[0x21] = '\0';
      pcVar6[0x22] = '\0';
      pcVar6[0x23] = '\0';
      pcVar6[0x24] = '\0';
      pcVar6[0x25] = '\0';
      pcVar6[0x26] = '\0';
      pcVar6[0x27] = '\0';
      if (puVar1 == (undefined1 *)0x0) {
        puVar1 = puVar5;
      }
      else if (puVar5 != (undefined1 *)0x0) {
        *puVar1 = 0x86;
        *(undefined1 **)(puVar1 + 0x50) = puVar5;
      }
      puVar5 = puVar1;
      lVar3 = lVar3 + 1;
      lVar4 = lVar4 + 0x18;
    } while (lVar3 < *param_3);
    if (puVar5 != (undefined1 *)0x0) {
      if (*(long *)(puVar5 + 0x50) != 0) {
        *(uint *)(puVar5 + 4) = *(uint *)(puVar5 + 4) | 0x400;
      }
      goto LAB_01095090;
    }
  }
  puVar5 = (undefined1 *)0x0;
LAB_01095090:
  exprListDeleteNN(*param_1,param_3);
  return puVar5;
}

